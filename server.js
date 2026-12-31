const express = require('express');
const crypto = require('crypto');
const admin = require('firebase-admin');

admin.initializeApp({
  credential: admin.credential.cert({
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey: (process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n')
  })
});

const db = admin.firestore();
const licenses = db.collection('licenses');
const configRef = db.collection('remote_config').doc('global');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const ADMIN_SECRET = process.env.ADMIN_SECRET || 'CHANGE_ME';
const HMAC_SECRET  = process.env.HMAC_SECRET  || 'CHANGE_ME_HMAC';

function sign(s) {
  return crypto.createHmac('sha256', HMAC_SECRET).update(s).digest('hex');
}

async function ensureConfig() {
  const snap = await configRef.get();
  if (!snap.exists) {
    await configRef.set({
      config_version: 1, maintenance: false, maintenance_msg: '',
      offsets: {}, updated_at: Math.floor(Date.now()/1000)
    });
  }
}

app.post('/admin/generate', async (req, res) => {
  const { admin_pass, hours, count = 1, note = '' } = req.body;
  if (admin_pass !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  const keys = [];
  for (let i = 0; i < count; i++) {
    const key = 'VYRO-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    await licenses.doc(key).set({
      license_key: key, duration_hours: hours, created_at: Math.floor(Date.now()/1000),
      activated_at: null, expires_at: null, hwid: null, status: 'unused', note
    });
    keys.push(key);
  }
  res.json({ keys });
});

app.post('/admin/list', async (req, res) => {
  const { admin_pass } = req.body;
  if (admin_pass !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  const snap = await licenses.orderBy('created_at', 'desc').limit(200).get();
  res.json(snap.docs.map(d => ({ id: d.id, ...d.data() })));
});

app.post('/admin/revoke', async (req, res) => {
  const { admin_pass, license_key } = req.body;
  if (admin_pass !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  await licenses.doc(license_key).update({ status: 'revoked' });
  res.json({ ok: true });
});

app.post('/verify', async (req, res) => {
  const { license_key, hwid } = req.body;
  if (!license_key || !hwid) return res.json({ status: false, error: 'BAD_REQUEST' });
  const snap = await licenses.doc(license_key).get();
  if (!snap.exists) return res.json({ status: false, error: 'INVALID KEY' });
  const data = snap.data();
  if (data.status === 'revoked') return res.json({ status: false, error: 'REVOKED' });

  const now = Math.floor(Date.now() / 1000);

  if (!data.activated_at) {
    const expires = now + data.duration_hours * 3600;
    await licenses.doc(license_key).update({
      activated_at: now, expires_at: expires, hwid, status: 'active'
    });
    return res.json({ status: true, expires_at: expires, remaining: expires - now,
      sig: sign(`${license_key}:${hwid}:${expires}`) });
  }

  if (data.hwid !== hwid) return res.json({ status: false, error: 'HWID MISMATCH' });
  if (now >= data.expires_at) {
    await licenses.doc(license_key).update({ status: 'expired' });
    return res.json({ status: false, error: 'EXPIRED KEY' });
  }

  res.json({ status: true, expires_at: data.expires_at, remaining: data.expires_at - now,
    sig: sign(`${license_key}:${hwid}:${data.expires_at}`) });
});

app.post('/heartbeat', async (req, res) => {
  const { license_key, hwid, config_version } = req.body;
  const snap = await licenses.doc(license_key).get();
  const cfgSnap = await configRef.get();
  const cfg = cfgSnap.exists ? cfgSnap.data() : {};
  const now = Math.floor(Date.now() / 1000);
  const lic = snap.exists ? snap.data() : null;
  if (!lic || lic.hwid !== hwid || lic.status === 'revoked' || now >= (lic.expires_at || 0))
    return res.json({ alive: false });
  res.json({
    alive: true,
    remaining: lic.expires_at - now,
    config_version: cfg.config_version || 1,
    config_changed: (cfg.config_version || 1) !== (config_version || 0),
    maintenance: !!cfg.maintenance
  });
});

app.get('/config', async (req, res) => {
  await ensureConfig();
  const snap = await configRef.get();
  const cfg = snap.data();
  res.json({
    config_version: cfg.config_version || 1,
    maintenance: !!cfg.maintenance,
    maintenance_msg: cfg.maintenance_msg || '',
    offsets: cfg.offsets || {}
  });
});

app.post('/admin/maintenance', async (req, res) => {
  const { admin_pass, on, msg } = req.body;
  if (admin_pass !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  await configRef.set({
    maintenance: !!on,
    maintenance_msg: msg || '',
    updated_at: Math.floor(Date.now() / 1000)
  }, { merge: true });
  res.json({ ok: true, maintenance: !!on });
});

app.post('/admin/offsets', async (req, res) => {
  const { admin_pass, offsets } = req.body;
  if (admin_pass !== ADMIN_SECRET) return res.status(403).json({ error: 'forbidden' });
  if (typeof offsets !== 'object') return res.status(400).json({ error: 'offsets must be object' });
  const snap = await configRef.get();
  const cur = snap.exists ? snap.data() : {};
  const next = (cur.config_version || 1) + 1;
  await configRef.set({
    offsets, config_version: next, maintenance: false,
    updated_at: Math.floor(Date.now() / 1000)
  }, { merge: true });
  res.json({ ok: true, config_version: next });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server on ' + PORT));

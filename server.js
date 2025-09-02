require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const mongoose = require('mongoose');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const cron = require('node-cron');
const { v4: uuidv4 } = require('uuid');

const PORT = process.env.PORT || 4000;
const MONGODB_URI = process.env.MONGODB_URI || process.env.DATABASE_URL || 'mongodb://localhost:27017/logdb';

const app = express();
app.use(bodyParser.json({ limit: '2mb' }));

// Mongoose models
const { Schema } = mongoose;

const LogSchema = new Schema({
  ts: { type: Date, required: true, index: true },
  level: { type: String, required: true, index: true },
  service: { type: String, required: true, index: true },
  route: String,
  method: String,
  userId: String,
  sessionId: String,
  message: String,
  meta: { type: Schema.Types.Mixed }
}, { collection: 'logs' });
LogSchema.index({ service: 1, ts: -1 });

const ErrorGroupSchema = new Schema({
  fingerprint: { type: String, required: true, unique: true, index: true },
  firstSeen: { type: Date, required: true },
  lastSeen: { type: Date, required: true, index: true },
  count: { type: Number, default: 0 },
  status: { type: String, default: 'open' },
  severity: String,
  sampleEvent: { type: Schema.Types.Mixed }
}, { collection: 'errors' });

const ErrorOccurrenceSchema = new Schema({
  fingerprint: { type: String, required: true, index: true },
  ts: { type: Date, required: true, index: true },
  event: { type: Schema.Types.Mixed }
}, { collection: 'error_occurrences' });

const AlertSchema = new Schema({
  fingerprint: String,
  triggeredAt: { type: Date, required: true, index: true },
  severity: String,
  message: String,
  resolved: { type: Boolean, default: false },
  resolvedAt: Date
}, { collection: 'alerts' });

const Log = mongoose.model('Log', LogSchema);
const ErrorGroup = mongoose.model('ErrorGroup', ErrorGroupSchema);
const ErrorOccurrence = mongoose.model('ErrorOccurrence', ErrorOccurrenceSchema);
const Alert = mongoose.model('Alert', AlertSchema);

// Helpers
function now() { return new Date().toISOString(); }
function sha256Hex(str) { return crypto.createHash('sha256').update(str).digest('hex'); }

function redactPII(obj) {
  try {
    const s = JSON.stringify(obj);
    const red = s
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '[REDACTED_IP]')
      .replace(/(Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*/gi, '$1[REDACTED]')
      .replace(/([A-Za-z0-9_\-]{40,})/g, '[REDACTED]');
    return JSON.parse(red);
  } catch (e) { return obj; }
}

function extractTopStackFrame(stack) {
  if (!stack) return '';
  const lines = stack.split('').map(l => l.trim()).filter(Boolean);
  for (const line of lines) if (line.startsWith('at ')) return line;
  return lines[0] || '';
}

function truncate(s, n) { if (!s) return s; return s.length>n? s.substring(0,n)+'...': s; }

async function triggerAlert(fingerprint, severity='high', message='') {
  try {
    const a = new Alert({ fingerprint, triggeredAt: new Date(), severity, message });
    await a.save();
    console.log(`[ALERT:${severity}] ${new Date().toISOString()} - ${fingerprint} - ${message}`);

    const wh = process.env.ALERT_WEBHOOK_URL;
    if (wh) {
      try {
        if (typeof fetch === 'function') {
          fetch(wh, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ fingerprint, severity, message, ts: new Date().toISOString() }) }).catch(e => console.error('webhook err', e));
        }
      } catch (e) { /* ignore */ }
    }
  } catch (e) { console.error('triggerAlert err', e); }
}

// Rate limiters
const genericLimiter = rateLimit({ windowMs: 60 * 1000, max: 1000 });
const logsLimiter = rateLimit({ windowMs: 60*1000, max: 200, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many log submissions' } });
const errorsLimiter = rateLimit({ windowMs: 60*1000, max: 200, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many error submissions' } });

app.use(genericLimiter);

// Admin JWT middleware
function requireAdmin(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'missing auth' });
  const parts = auth.split(' ');
  if (parts.length !== 2) return res.status(401).json({ error: 'bad auth format' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET );
    if (payload.role !== 'admin') return res.status(403).json({ error: 'admin only' });
    req.user = payload;
    next();
  } catch (e) { return res.status(401).json({ error: 'invalid token'+e }); }
}

app.post('/logs', logsLimiter, async (req, res) => {
  const body = req.body;
  const entries = Array.isArray(body) ? body : [body];
  const accepted = [];
  const bad = [];
  const docs = [];
  for (const e of entries) {
    if (!e.level || !e.service || !e.timestamp) { bad.push({ entry: e, reason: 'level/service/timestamp required' }); continue; }
    const ts = new Date(e.timestamp);
    if (isNaN(ts.getTime())) { bad.push({ entry: e, reason: 'invalid timestamp' }); continue; }
    const clean = redactPII(e);
    docs.push({ ts, level: clean.level, service: clean.service, route: clean.route||null, method: clean.method||null, userId: clean.userId||clean.userid||null, sessionId: clean.sessionId||clean.sessionid||null, message: clean.message||null, meta: clean.meta||null });
  }
  if (bad.length) return res.status(400).json({ accepted: 0, errors: bad });
  try {
    const r = await Log.insertMany(docs, { ordered: false });
    return res.status(201).json({ accepted: r.length });
  } catch (err) {
    // partial success handling
    if (err && err.insertedDocs) return res.status(201).json({ accepted: err.insertedDocs.length });
    console.error('insertMany logs err', err);
    return res.status(500).json({ error: 'db_error' });
  }
});

app.post('/errors', errorsLimiter, async (req, res) => {
  const e = req.body;
  if (!e || !e.error_message) return res.status(400).json({ error: 'missing error_message' });
  const route = e.route || '';
  const topStack = extractTopStackFrame(e.stack || '');
  const fingerprint = e.fingerprint || sha256Hex((e.error_message||'') + '|' + topStack + '|' + route);
  const ts = e.timestamp ? new Date(e.timestamp) : new Date();
  const safeEvent = redactPII(e);

  const session = await mongoose.startSession();
  session.startTransaction();
  try {
    const existing = await ErrorGroup.findOne({ fingerprint }).session(session);
    if (!existing) {
      const grp = new ErrorGroup({ fingerprint, firstSeen: ts, lastSeen: ts, count: 1, status: 'open', severity: e.level || 'error', sampleEvent: safeEvent });
      await grp.save({ session });
      const occ = new ErrorOccurrence({ fingerprint, ts, event: safeEvent });
      await occ.save({ session });
      await triggerAlert(fingerprint, 'high', `New error fingerprint: ${fingerprint} - ${truncate(safeEvent.error_message,120)}`);
    } else {
      existing.lastSeen = ts;
      existing.count = (existing.count || 0) + 1;
      await existing.save({ session });
      const occ = new ErrorOccurrence({ fingerprint, ts, event: safeEvent });
      await occ.save({ session });
    }
    // check window threshold
    const threshold = parseInt(process.env.ERROR_ALERT_THRESHOLD || '50',10);
    const windowMin = parseInt(process.env.ERROR_ALERT_WINDOW_MIN || '10',10);
    const windowSince = new Date(Date.now() - windowMin*60*1000);
    const countWindow = await ErrorOccurrence.countDocuments({ fingerprint, ts: { $gte: windowSince } }).session(session);
    if (countWindow > threshold) await triggerAlert(fingerprint, 'critical', `Fingerprint ${fingerprint} exceeded ${threshold} occurrences in ${windowMin} minutes (count=${countWindow})`);
    await session.commitTransaction();
    session.endSession();
    return res.status(201).json({ fingerprint });
  } catch (err) {
    await session.abortTransaction();
    session.endSession();
    console.error('errors insert err', err);
    return res.status(500).json({ error: 'db_error' });
  }
});

app.get('/',(req,res)=>{
    return res.json({msg: "Logging service is running"});
})

app.get('/logs', requireAdmin, async (req, res) => {
  try {
    const { from, to, level, service, userId, route, q, limit=50, page=1, sort='ts' } = req.query;
    const filter = {};
    if (from) filter.ts = Object.assign(filter.ts||{}, { $gte: new Date(from) });
    if (to) filter.ts = Object.assign(filter.ts||{}, { $lte: new Date(to) });
    if (level) filter.level = level;
    if (service) filter.service = service;
    if (userId) filter.userId = userId;
    if (route) filter.route = route;
    if (q) filter.$or = [{ message: { $regex: q, $options: 'i' } }, { 'meta': { $regex: q, $options: 'i' } }];
    const l = Math.min(parseInt(limit,10)||50, 200);
    const p = Math.max(parseInt(page,10)||1,1);
    const docs = await Log.find(filter).sort({ [sort]: -1 }).skip((p-1)*l).limit(l).lean();
    return res.json({ meta: { page: p, limit: l, returned: docs.length }, data: docs });
  } catch (err) { console.error('logs query err', err); return res.status(500).json({ error: 'db_error' }); }
});

app.get('/errors', requireAdmin, async (req, res) => {
  try {
    const { status, service, limit=50, page=1, sort='lastSeen' } = req.query;
    const filter = {};
    if (status) filter.status = status;
    if (service) filter['sampleEvent.service'] = service;
    const l = Math.min(parseInt(limit,10)||50, 200);
    const p = Math.max(parseInt(page,10)||1,1);
    const docs = await ErrorGroup.find(filter).sort({ [sort]: -1 }).skip((p-1)*l).limit(l).lean();
    return res.json({ meta: { page: p, limit: l, returned: docs.length }, data: docs });
  } catch (err) { console.error('errors list err', err); return res.status(500).json({ error: 'db_error' }); }
});

app.get('/errors/:fingerprint', requireAdmin, async (req, res) => {
  try {
    const fingerprint = req.params.fingerprint;
    const group = await ErrorGroup.findOne({ fingerprint }).lean();
    if (!group) return res.status(404).json({ error: 'not found' });
    const occurrences = await ErrorOccurrence.find({ fingerprint }).sort({ ts: -1 }).limit(100).lean();
    return res.json({ group, occurrences });
  } catch (err) { console.error('error detail err', err); return res.status(500).json({ error: 'db_error' }); }
});

app.post('/errors/:fingerprint/resolve', requireAdmin, async (req, res) => {
  try {
    const fingerprint = req.params.fingerprint;
    const updated = await ErrorGroup.findOneAndUpdate({ fingerprint }, { status: 'resolved' }, { new: true });
    if (!updated) return res.status(404).json({ error: 'not found' });
    const a = new Alert({ fingerprint, triggeredAt: new Date(), severity: 'info', message: 'Manually resolved', resolved: true, resolvedAt: new Date() });
    await a.save();
    return res.json({ ok: true, updated });
  } catch (err) { console.error('resolve err', err); return res.status(500).json({ error: 'db_error' }); }
});

/* ---------------------- Alerts view ---------------------- */
app.get('/alerts', requireAdmin, async (req, res) => {
  try {
    const docs = await Alert.find().sort({ triggeredAt: -1 }).limit(200).lean();
    return res.json({ data: docs });
  } catch (err) { console.error('alerts err', err); return res.status(500).json({ error: 'db_error' }); }
});

/* ---------------------- Middleware: request logging + uncaught error capture ---------------------- */
app.use(async (req, res, next) => {
  const start = Date.now();
  res.on('finish', async () => {
    try {
      const entry = {
        ts: new Date(),
        level: res.statusCode >= 500 ? 'error' : res.statusCode >=400 ? 'warn' : 'info',
        service: process.env.SERVICE_NAME || 'unknown',
        route: req.originalUrl,
        method: req.method,
        userId: req.user?.id || req.headers['x-user-id'] || null,
        sessionId: req.headers['x-session-id'] || null,
        message: `Request ${res.statusCode}`,
        meta: { statusCode: res.statusCode, duration_ms: Date.now()-start }
      };
      await Log.create(entry);
    } catch (e) { console.error('request logger error', e); }
  });
  next();
});

// central error handling middleware
app.use(async (err, req, res, next) => {
  console.error('Unhandled error caught by middleware', err);
  try {
    const payload = {
      service: process.env.SERVICE_NAME || 'unknown',
      route: req?.originalUrl || null,
      method: req?.method || null,
      userId: req.user?.id || req.headers['x-user-id'] || null,
      sessionId: req.headers['x-session-id'] || null,
      error_message: err?.message || 'unknown',
      stack: err?.stack || '',
      level: 'error',
      timestamp: new Date().toISOString()
    };
    const top = extractTopStackFrame(payload.stack||'');
    const fingerprint = sha256Hex((payload.error_message||'') + '|' + top + '|' + (payload.route||''));
    const safe = redactPII(payload);
    const ts = new Date();

    const session = await mongoose.startSession();
    session.startTransaction();
    try {
      const existing = await ErrorGroup.findOne({ fingerprint }).session(session);
      if (!existing) {
        const grp = new ErrorGroup({ fingerprint, firstSeen: ts, lastSeen: ts, count: 1, status: 'open', severity: 'error', sampleEvent: safe });
        await grp.save({ session });
        await new ErrorOccurrence({ fingerprint, ts, event: safe }).save({ session });
        await triggerAlert(fingerprint, 'high', `New error fingerprint: ${fingerprint} - ${truncate(safe.error_message,120)}`);
      } else {
        existing.lastSeen = ts;
        existing.count = (existing.count || 0) + 1;
        await existing.save({ session });
        await new ErrorOccurrence({ fingerprint, ts, event: safe }).save({ session });
      }
      await session.commitTransaction();
      session.endSession();
    } catch (e2) {
      await session.abortTransaction();
      session.endSession();
      console.error('error handler DB err', e2);
    }
  } catch (e3) { console.error('error middleware failed', e3); }
  if (!res.headersSent) res.status(500).json({ error: 'Internal server error' });
});

/* ---------------------- Health + start ---------------------- */
app.get('/health', (req,res) => res.json({ ok: true, ts: now() }));

(async ()=>{
  try {
    await mongoose.connect(MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true });
    console.log('Connected to MongoDB');
    app.listen(PORT, ()=> console.log(`Activity Logging API listening on ${PORT}`));
    // schedule cleanup job: daily at 03:00
    const retention = parseInt(process.env.LOG_RETENTION_DAYS||'30',10);
    cron.schedule('0 3 * * *', async ()=>{
      try {
        const cutoff = new Date(Date.now() - retention*24*60*60*1000);
        const r = await Log.deleteMany({ ts: { $lt: cutoff } });
        console.log('cleanup: removed old logs before', cutoff.toISOString(), 'deletedCount=', r.deletedCount);
      } catch (err) { console.error('cleanup err', err); }
    });
  } catch (err) { console.error('startup err', err); process.exit(1); }
})();

module.exports.Log = Log;
module.exports.ErrorGroup = ErrorGroup;
module.exports.ErrorOccurrence = ErrorOccurrence;
module.exports.sha256Hex = sha256Hex;
module.exports.extractTopStackFrame = extractTopStackFrame;
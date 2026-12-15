/* ExportDesk local Node.js server: serves the frontend, protects sessions, and persists business/blockchain audit records. */
/*
 * ExportDesk local backend.
 * - Serves the existing frontend and JSON API.
 * - Stores business records in data/db.json.
 * - Stores salted password hashes and expiring local sessions in data/auth.json.
 * This is intended for a trusted, single-computer/local-network prototype, not public hosting.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const PORT = Number(process.env.PORT || 3000);
const SESSION_DAYS = 30;
const MODULES = ['enquiries','orders','imports','suppliers','payments','packingLists','quotations','costing','bankLC','shipments','commercialInvoices','proformaInvoices','compliance'];

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ company: {}, enquiries: [], orders: [], imports: [], suppliers: [], payments: [], packingLists: [], quotations: [], costing: [], bankLC: [], shipments: [], commercialInvoices: [], proformaInvoices: [], compliance: [], blockchainRecords: [] }, null, 2));
if (!fs.existsSync(AUTH_FILE)) fs.writeFileSync(AUTH_FILE, JSON.stringify({ websitePassword: null, accounts: [], sessions: {} }, null, 2));

// Read and write helpers keep the local JSON files as the app's simple persistent database.
function readJSON(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
function readDB() { const db = readJSON(DB_FILE, { company: {}, ...Object.fromEntries(MODULES.map(k => [k, []])), blockchainRecords: [] }); db.blockchainRecords ||= []; return db; }
function writeDB(db) { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }
function readAuth() { return readJSON(AUTH_FILE, { websitePassword: null, accounts: [], sessions: {} }); }
function writeAuth(auth) { fs.writeFileSync(AUTH_FILE, JSON.stringify(auth, null, 2)); }
function send(res, status, body, type='application/json; charset=utf-8', extraHeaders={}) {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}
function readBody(req) { return new Promise((resolve, reject) => { let raw=''; req.on('data', chunk => { raw += chunk; if (raw.length > 1_000_000) reject(new Error('Request too large')); }); req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('Invalid JSON')); } }); req.on('error', reject); }); }

// Passwords are never stored in plain text. Each password receives a unique random salt.
function hashPassword(password, salt=crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, saved) {
  if (!saved?.salt || !saved?.hash) return false;
  const candidate = Buffer.from(hashPassword(password, saved.salt).hash, 'hex');
  const expected = Buffer.from(saved.hash, 'hex');
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}
function parseCookies(req) {
  const result = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index > -1) result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return result;
}
function currentSession(req, auth) {
  const token = parseCookies(req).exportdesk_session;
  if (!token) return null;
  const key = crypto.createHash('sha256').update(token).digest('hex');
  const session = auth.sessions[key];
  if (!session || session.expiresAt < Date.now()) { delete auth.sessions[key]; writeAuth(auth); return null; }
  return { ...session, key };
}
function createSession(res, auth, stage, accountId=null) {
  const token = crypto.randomBytes(32).toString('hex');
  const key = crypto.createHash('sha256').update(token).digest('hex');
  auth.sessions[key] = { stage, accountId, expiresAt: Date.now() + SESSION_DAYS * 86400000 };
  writeAuth(auth);
  res.setHeader('Set-Cookie', `exportdesk_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}`);
}
function clearSession(req, res, auth) {
  const session = currentSession(req, auth);
  if (session) delete auth.sessions[session.key];
  writeAuth(auth);
  res.setHeader('Set-Cookie', 'exportdesk_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}
function validPassword(value) { return typeof value === 'string' && value.length >= 8 && value.length <= 128; }
function safeAccount(account) { return { id: account.id, name: account.name, email: account.email }; }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname.startsWith('/api/')) {
    try {
      const auth = readAuth();
      const session = currentSession(req, auth);

      // Authentication endpoints are public so the first-run setup and login screens can load.
      if (url.pathname === '/api/auth/status' && req.method === 'GET') {
        return send(res, 200, { setupRequired: !auth.websitePassword, websiteUnlocked: session?.stage === 'site' || session?.stage === 'user', loggedIn: session?.stage === 'user', accountCount: auth.accounts.length, account: session?.stage === 'user' ? safeAccount(auth.accounts.find(a => a.id === session.accountId)) : null });
      }
      if (url.pathname === '/api/auth/setup' && req.method === 'POST') {
        if (auth.websitePassword) return send(res, 409, { error: 'Initial setup is already complete.' });
        const body = await readBody(req);
        if (!validPassword(body.websitePassword) || !validPassword(body.password)) return send(res, 400, { error: 'Website and account passwords must be at least 8 characters.' });
        if (!String(body.name || '').trim() || !/^\S+@\S+\.\S+$/.test(String(body.email || ''))) return send(res, 400, { error: 'Enter your name and a valid email address.' });
        auth.websitePassword = hashPassword(body.websitePassword);
        const account = { id: crypto.randomUUID(), name: String(body.name).trim(), email: String(body.email).trim().toLowerCase(), password: hashPassword(body.password), createdAt: new Date().toISOString() };
        auth.accounts.push(account); createSession(res, auth, 'user', account.id);
        return send(res, 201, { ok: true, account: safeAccount(account) });
      }
      if (url.pathname === '/api/auth/unlock' && req.method === 'POST') {
        const body = await readBody(req);
        if (!auth.websitePassword) return send(res, 409, { error: 'Complete first-time setup first.' });
        if (!verifyPassword(body.websitePassword, auth.websitePassword)) return send(res, 401, { error: 'Incorrect website password.' });
        createSession(res, auth, 'site');
        return send(res, 200, { ok: true });
      }
      if (url.pathname === '/api/auth/login' && req.method === 'POST') {
        const body = await readBody(req);
        const account = auth.accounts.find(a => a.email === String(body.email || '').trim().toLowerCase());
        if (!account || !verifyPassword(body.password, account.password)) return send(res, 401, { error: 'Email or password is incorrect.' });
        createSession(res, auth, 'user', account.id);
        return send(res, 200, { ok: true, account: safeAccount(account) });
      }
      if (url.pathname === '/api/auth/register' && req.method === 'POST') {
        if (session?.stage !== 'site' && session?.stage !== 'user') return send(res, 401, { error: 'Unlock the website first.' });
        const body = await readBody(req);
        if (!String(body.name || '').trim() || !/^\S+@\S+\.\S+$/.test(String(body.email || '')) || !validPassword(body.password)) return send(res, 400, { error: 'Enter a name, valid email and password of at least 8 characters.' });
        const email = String(body.email).trim().toLowerCase();
        if (auth.accounts.some(a => a.email === email)) return send(res, 409, { error: 'An account with this email already exists.' });
        const account = { id: crypto.randomUUID(), name: String(body.name).trim(), email, password: hashPassword(body.password), createdAt: new Date().toISOString() };
        auth.accounts.push(account); createSession(res, auth, 'user', account.id);
        return send(res, 201, { ok: true, account: safeAccount(account) });
      }
      if (url.pathname === '/api/auth/forgot-password' && req.method === 'POST') {
        const body = await readBody(req);
        if (!verifyPassword(body.websitePassword, auth.websitePassword)) return send(res, 401, { error: 'Website password is incorrect. It is required to reset an account password.' });
        if (!validPassword(body.newPassword)) return send(res, 400, { error: 'New password must be at least 8 characters.' });
        const account = auth.accounts.find(a => a.email === String(body.email || '').trim().toLowerCase());
        if (!account) return send(res, 404, { error: 'No account exists with that email.' });
        account.password = hashPassword(body.newPassword); writeAuth(auth);
        return send(res, 200, { ok: true, message: 'Password reset. You can now sign in.' });
      }
      if (url.pathname === '/api/auth/change-website-password' && req.method === 'POST') {
        if (session?.stage !== 'user') return send(res, 401, { error: 'Sign in first.' });
        const body = await readBody(req);
        if (!verifyPassword(body.currentPassword, auth.websitePassword)) return send(res, 401, { error: 'Current website password is incorrect.' });
        if (!validPassword(body.newPassword)) return send(res, 400, { error: 'New website password must be at least 8 characters.' });
        auth.websitePassword = hashPassword(body.newPassword); writeAuth(auth);
        return send(res, 200, { ok: true });
      }
      if (url.pathname === '/api/auth/logout' && req.method === 'POST') { clearSession(req, res, auth); return send(res, 200, { ok: true }); }

      // All business data is private until both the website gate and account login are passed.
      if (session?.stage !== 'user') return send(res, 401, { error: 'Please unlock the website and sign in.' });
      if (url.pathname === '/api/health' && req.method === 'GET') return send(res, 200, { ok: true, app: 'ExportDesk' });
      if (url.pathname === '/api/data' && req.method === 'GET') return send(res, 200, readDB());
      if (url.pathname === '/api/company' && req.method === 'PUT') { const db=readDB(); db.company=await readBody(req); writeDB(db); return send(res,200,db.company); }
      if (url.pathname === '/api/restore' && req.method === 'POST') { const incoming=await readBody(req); const clean={ company: incoming.company && typeof incoming.company==='object' ? incoming.company : {}, blockchainRecords: Array.isArray(incoming.blockchainRecords) ? incoming.blockchainRecords : [] }; for (const key of MODULES) clean[key]=Array.isArray(incoming[key]) ? incoming[key] : []; writeDB(clean); return send(res,200,{ok:true}); }
      // Blockchain receipts are stored locally for the user's audit trail; the record hash itself is on-chain.
      if (url.pathname === '/api/blockchain/records' && req.method === 'GET') return send(res, 200, readDB().blockchainRecords || []);
      if (url.pathname === '/api/blockchain/records' && req.method === 'POST') {
        const body = await readBody(req);
        if (!/^0x[0-9a-fA-F]{64}$/.test(String(body.txHash || ''))) return send(res, 400, { error: 'A valid transaction hash is required.' });
        if (!/^0x[0-9a-fA-F]{40}$/.test(String(body.walletAddress || ''))) return send(res, 400, { error: 'A valid wallet address is required.' });
        if (!/^[a-fA-F0-9]{64}$/.test(String(body.dataHash || ''))) return send(res, 400, { error: 'A valid record hash is required.' });
        if (!/^[a-fA-F0-9]{64}$/.test(String(body.salt || ''))) return send(res, 400, { error: 'A valid local verification salt is required.' });
        const db = readDB(); db.blockchainRecords ||= [];
        const entry = { id: crypto.randomUUID(), module: String(body.module || '').slice(0,40), recordId: String(body.recordId || '').slice(0,100), dataHash: String(body.dataHash).toLowerCase(), salt: String(body.salt).toLowerCase(), txHash: String(body.txHash).toLowerCase(), walletAddress: String(body.walletAddress).toLowerCase(), chainId: String(body.chainId || ''), status: body.status === 'confirmed' ? 'confirmed' : 'pending', explorerUrl: String(body.explorerUrl || '').slice(0,500), createdAt: new Date().toISOString() };
        db.blockchainRecords.unshift(entry); writeDB(db); return send(res, 201, entry);
      }
      const chainRecordMatch = url.pathname.match(/^\/api\/blockchain\/records\/([^/]+)$/);
      if (chainRecordMatch && req.method === 'PUT') {
        const body = await readBody(req); const db = readDB(); const entry = (db.blockchainRecords || []).find(x => x.id === chainRecordMatch[1]);
        if (!entry) return send(res, 404, { error: 'Blockchain record not found.' });
        if (!['pending','confirmed','failed'].includes(body.status)) return send(res, 400, { error: 'Invalid blockchain status.' });
        entry.status = body.status; entry.updatedAt = new Date().toISOString(); writeDB(db); return send(res, 200, entry);
      }
      const match = url.pathname.match(/^\/api\/([a-zA-Z]+)(?:\/([^/]+))?$/);
      if (!match || !MODULES.includes(match[1])) return send(res, 404, { error: 'API route not found' });
      const [, moduleName, recordId] = match; const db=readDB(); db[moduleName] ||= [];
      if (req.method === 'GET') return send(res, 200, db[moduleName]);
      if (req.method === 'POST' && !recordId) { const payload=await readBody(req); const record={ ...payload, id: crypto.randomUUID(), createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }; db[moduleName].unshift(record); writeDB(db); return send(res,201,record); }
      if (req.method === 'PUT' && recordId) { const index=db[moduleName].findIndex(x=>x.id===recordId); if(index<0)return send(res,404,{error:'Record not found'}); const payload=await readBody(req); db[moduleName][index]={...db[moduleName][index],...payload,id:recordId,updatedAt:new Date().toISOString()}; writeDB(db); return send(res,200,db[moduleName][index]); }
      if (req.method === 'DELETE' && recordId) { const before=db[moduleName].length; db[moduleName]=db[moduleName].filter(x=>x.id!==recordId); if(before===db[moduleName].length)return send(res,404,{error:'Record not found'}); writeDB(db); return send(res,200,{ok:true}); }
      return send(res,405,{error:'Method not allowed'});
    } catch (error) { return send(res,400,{error:error.message || 'Request failed'}); }
  }

  // Static file serving for the browser app; path checks prevent reading files outside this folder.
  let pathname = decodeURIComponent(url.pathname); if (pathname === '/') pathname='/index.html';
  const file = path.resolve(ROOT, '.' + pathname);
  if (!file.startsWith(ROOT + path.sep) && file !== path.join(ROOT,'index.html')) return send(res,403,'Forbidden','text/plain');
  fs.readFile(file,(err,content)=>{ if(err)return send(res,404,'Not found','text/plain'); const ext=path.extname(file); const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml'}; send(res,200,content,types[ext]||'application/octet-stream'); });
});
server.listen(PORT,'127.0.0.1',()=>console.log(`ExportDesk running at http://127.0.0.1:${PORT}`));

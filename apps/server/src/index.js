import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import Database from 'better-sqlite3';
import { Server } from 'socket.io';
import { randomUUID, randomInt } from 'node:crypto';
import { authenticator } from 'otplib';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';

const PORT = Number(process.env.PORT || 3100);
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_SECRET_BEFORE_DEPLOYING';
if (process.env.NODE_ENV === 'production' && (!process.env.JWT_SECRET || JWT_SECRET.length < 40)) throw new Error('Set a random JWT_SECRET of at least 40 characters in production.');
if (process.env.NODE_ENV === 'production' && !process.env.CLIENT_ORIGIN) throw new Error('Set CLIENT_ORIGIN to the exact deployed Shrapnelx website origin in production.');
const db = new Database(process.env.DB_PATH || 'seld.db');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS servers(id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL, invite_code TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(user_id TEXT NOT NULL, server_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member', PRIMARY KEY(user_id,server_id));
CREATE TABLE IF NOT EXISTS channels(id TEXT PRIMARY KEY, server_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'text', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, channel_id TEXT NOT NULL, user_id TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS friendships(id TEXT PRIMARY KEY, from_user TEXT NOT NULL, to_user TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL, UNIQUE(from_user,to_user));
CREATE TABLE IF NOT EXISTS profiles(user_id TEXT PRIMARY KEY, banner TEXT NOT NULL DEFAULT '', profile_color TEXT NOT NULL DEFAULT '#5865f2', nitro_pro INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS user_badges(user_id TEXT NOT NULL, badge TEXT NOT NULL, granted_at TEXT NOT NULL, PRIMARY KEY(user_id,badge));
CREATE TABLE IF NOT EXISTS user_entitlements(user_id TEXT NOT NULL, entitlement TEXT NOT NULL, granted_at TEXT NOT NULL, PRIMARY KEY(user_id,entitlement));
CREATE TABLE IF NOT EXISTS security_settings(user_id TEXT PRIMARY KEY, totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, phone_number TEXT, phone_enabled INTEGER NOT NULL DEFAULT 0, phone_code_hash TEXT, phone_code_expires INTEGER, phone_verified INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS security_events(id TEXT PRIMARY KEY,user_id TEXT,event TEXT NOT NULL,details TEXT,created_at TEXT NOT NULL);
`);
// Backfill profiles for accounts created before profile customization was added.
db.exec(`INSERT OR IGNORE INTO profiles(user_id) SELECT id FROM users;`);
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many sign-in attempts. Try again later.' } });
const securityLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 6, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many security-code requests. Try again later.' } });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 240, standardHeaders: true, legacyHeaders: false, message: { error: 'Request rate exceeded.' } });
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.CLIENT_ORIGIN?.split(',') || '*', methods: ['GET','POST'] } });
app.use(cors({ origin: process.env.CLIENT_ORIGIN?.split(',') || '*'}));
app.use(express.json({ limit: '8mb' }));
app.use('/api', apiLimiter);
const now = () => new Date().toISOString();
const tokenFor = u => jwt.sign({ id: u.id, username: u.username, scope: 'user' }, JWT_SECRET, { expiresIn: '12h' });
const challengeFor = u => jwt.sign({ id: u.id, scope: 'mfa' }, JWT_SECRET, { expiresIn: '5m' });
const audit = (userId,event,details='') => db.prepare('INSERT INTO security_events VALUES(?,?,?,?,?)').run(randomUUID(),userId,event,String(details).slice(0,300),now());
const securityFor = id => db.prepare('SELECT * FROM security_settings WHERE user_id=?').get(id) || {};
async function sendSms(to,body){ const {TWILIO_ACCOUNT_SID:sid,TWILIO_AUTH_TOKEN:secret,TWILIO_FROM_NUMBER:from}=process.env; if(!sid||!secret||!from) throw new Error('Phone verification is not configured by the Shrapnelx operator.'); const form=new URLSearchParams({To:to,From:from,Body:body}); const response=await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`,{method:'POST',headers:{Authorization:'Basic '+Buffer.from(`${sid}:${secret}`).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},body:form}); if(!response.ok) throw new Error('SMS provider rejected the request.'); }
function auth(req,res,next){ try { const t=(req.headers.authorization||'').replace(/^Bearer\s+/,''); if(!t) throw new Error(); req.user=jwt.verify(t,JWT_SECRET); if(req.user.scope!=='user') throw new Error(); next(); } catch { res.status(401).json({error:'Sign in required'}); } }
const OWNER_EMAIL = String(process.env.OWNER_EMAIL || 'dodgecookiw@gmail.com').trim().toLowerCase();
const BADGES = ['owner','admin','developer','creator','tester','moderator','verified'];
const badgeRows = userId => db.prepare('SELECT badge FROM user_badges WHERE user_id=? ORDER BY granted_at').all(userId).map(x=>x.badge);
const publicUser = u => {
  db.prepare('INSERT OR IGNORE INTO profiles(user_id) VALUES(?)').run(u.id);
  const profile=db.prepare('SELECT banner,profile_color,nitro_pro FROM profiles WHERE user_id=?').get(u.id);
  const badges=badgeRows(u.id);
  const entitlements=db.prepare('SELECT entitlement FROM user_entitlements WHERE user_id=? ORDER BY granted_at').all(u.id).map(x=>x.entitlement);
  if (u.email?.toLowerCase()===OWNER_EMAIL && !badges.includes('owner')) badges.unshift('owner');
  return {id:u.id,username:u.username,email:u.email,banner:profile?.banner||'',profile_color:profile?.profile_color||'#5865f2',nitro_pro:!!profile?.nitro_pro,badges,entitlements,is_owner:u.email?.toLowerCase()===OWNER_EMAIL};
};
function ownerOnly(req,res,next){const u=db.prepare('SELECT email FROM users WHERE id=?').get(req.user.id);if(!u||u.email.toLowerCase()!==OWNER_EMAIL)return res.status(403).json({error:'Owner access only.'});next();}
app.get('/api/security/status',auth,(req,res)=>{const x=securityFor(req.user.id);res.json({totpEnabled:!!x.totp_enabled,phoneEnabled:!!x.phone_enabled,phoneNumber:x.phone_number||''});});
app.post('/api/security/totp/setup',auth,securityLimiter,(req,res)=>{const secret=authenticator.generateSecret();db.prepare('INSERT INTO security_settings(user_id,totp_secret,totp_enabled) VALUES(?,?,0) ON CONFLICT(user_id) DO UPDATE SET totp_secret=excluded.totp_secret,totp_enabled=0').run(req.user.id,secret);const u=db.prepare('SELECT email FROM users WHERE id=?').get(req.user.id);const otpauth=authenticator.keyuri(u.email,'Shrapnelx',secret);audit(req.user.id,'totp_setup_started');res.json({secret,otpauth});});
app.post('/api/security/totp/enable',auth,securityLimiter,(req,res)=>{const x=securityFor(req.user.id);const code=String(req.body?.code||'');if(!x.totp_secret||!/^\d{6}$/.test(code)||!authenticator.verify({token:code,secret:x.totp_secret}))return res.status(400).json({error:'Authenticator code did not verify.'});db.prepare('UPDATE security_settings SET totp_enabled=1 WHERE user_id=?').run(req.user.id);audit(req.user.id,'totp_enabled');res.json({ok:true});});
app.post('/api/security/totp/disable',auth,securityLimiter,(req,res)=>{const x=securityFor(req.user.id);if(!x.totp_enabled||!authenticator.verify({token:String(req.body?.code||''),secret:x.totp_secret}))return res.status(400).json({error:'Enter a valid authenticator code to disable 2FA.'});db.prepare('UPDATE security_settings SET totp_enabled=0,totp_secret=NULL WHERE user_id=?').run(req.user.id);audit(req.user.id,'totp_disabled');res.json({ok:true});});
app.post('/api/security/phone/send',auth,securityLimiter,async(req,res)=>{const phone=String(req.body?.phone||'').replace(/[\s()-]/g,'');if(!/^\+[1-9]\d{7,14}$/.test(phone))return res.status(400).json({error:'Use an international phone number, e.g. +14155550123.'});const code=String(randomInt(100000,1000000));try{await sendSms(phone,`Your Shrapnelx verification code is ${code}. It expires in 5 minutes.`);const hash=await bcrypt.hash(code,10);db.prepare('INSERT INTO security_settings(user_id,phone_number,phone_code_hash,phone_code_expires,phone_verified,phone_enabled) VALUES(?,?,?,?,0,0) ON CONFLICT(user_id) DO UPDATE SET phone_number=excluded.phone_number,phone_code_hash=excluded.phone_code_hash,phone_code_expires=excluded.phone_code_expires,phone_verified=0,phone_enabled=0').run(req.user.id,phone,hash,Date.now()+300000);audit(req.user.id,'phone_code_sent');res.json({ok:true,message:'Verification code sent.'});}catch(e){res.status(503).json({error:e.message});}});
app.post('/api/security/phone/verify',auth,securityLimiter,async(req,res)=>{const x=securityFor(req.user.id);const code=String(req.body?.code||'');if(!x.phone_code_hash||Date.now()>Number(x.phone_code_expires)||!/^\d{6}$/.test(code)||!await bcrypt.compare(code,x.phone_code_hash))return res.status(400).json({error:'Invalid or expired phone code.'});db.prepare('UPDATE security_settings SET phone_verified=1,phone_enabled=1,phone_code_hash=NULL,phone_code_expires=NULL WHERE user_id=?').run(req.user.id);audit(req.user.id,'phone_2fa_enabled');res.json({ok:true});});
app.post('/api/security/phone/disable',auth,securityLimiter,(req,res)=>{const x=securityFor(req.user.id);if(!x.phone_enabled||!x.phone_verified)return res.status(400).json({error:'Phone verification is not enabled.'});db.prepare('UPDATE security_settings SET phone_enabled=0,phone_verified=0,phone_number=NULL WHERE user_id=?').run(req.user.id);audit(req.user.id,'phone_2fa_disabled');res.json({ok:true});});
app.get('/api/health', (_,res)=>res.json({ok:true,name:'Shrapnelx API',version:'0.3.0'}));
app.post('/api/auth/register', authLimiter, async (req,res)=>{
  const {username,email,password}=req.body||{};
  if(!/^[a-zA-Z0-9_]{3,24}$/.test(username||'')) return res.status(400).json({error:'Username must be 3–24 characters (letters, numbers, underscores).'});
  if(!/^\S+@\S+\.\S+$/.test(email||'')) return res.status(400).json({error:'Enter a valid email address.'});
  if(typeof password!=='string'||password.length<8) return res.status(400).json({error:'Password must be at least 8 characters.'});
  try { const u={id:randomUUID(),username,email:email.toLowerCase(),password_hash:await bcrypt.hash(password,12),created_at:now()}; db.prepare('INSERT INTO users VALUES(?,?,?,?,?)').run(u.id,u.username,u.email,u.password_hash,u.created_at); res.json({token:tokenFor(u),user:publicUser(u)}); }
  catch(e){res.status(409).json({error:'That username or email is already registered.'});}
});
app.post('/api/auth/login', authLimiter, async (req,res)=>{
  const {email,password}=req.body||{}; const u=db.prepare('SELECT * FROM users WHERE email=?').get(String(email||'').toLowerCase());
  if(!u||!await bcrypt.compare(password||'',u.password_hash)) { if(u) audit(u.id,'login_failed'); return res.status(401).json({error:'Incorrect email or password.'}); }
  const sec=securityFor(u.id); if(sec.totp_enabled||sec.phone_enabled) return res.json({mfaRequired:true,challengeToken:challengeFor(u),methods:[...(sec.totp_enabled?['authenticator']:[]),...(sec.phone_enabled?['phone']:[])]});
  audit(u.id,'login_success'); res.json({token:tokenFor(u),user:publicUser(u)});
});
app.post('/api/auth/2fa/phone/send',authLimiter,async(req,res)=>{try{const payload=jwt.verify(String(req.body?.challengeToken||''),JWT_SECRET);if(payload.scope!=='mfa')throw new Error();const x=securityFor(payload.id);if(!x.phone_enabled||!x.phone_number)throw new Error();const code=String(randomInt(100000,1000000));await sendSms(x.phone_number,`Your Shrapnelx sign-in code is ${code}. It expires in 5 minutes.`);db.prepare('UPDATE security_settings SET phone_code_hash=?,phone_code_expires=? WHERE user_id=?').run(await bcrypt.hash(code,10),Date.now()+300000,payload.id);res.json({ok:true});}catch(e){res.status(400).json({error:e.message||'Could not send sign-in code.'});}});
app.post('/api/auth/2fa/verify',authLimiter,async(req,res)=>{try{const payload=jwt.verify(String(req.body?.challengeToken||''),JWT_SECRET);if(payload.scope!=='mfa')throw new Error();const sec=securityFor(payload.id);const method=String(req.body?.method||'');const code=String(req.body?.code||'').replace(/\s/g,'');let valid=false;if(method==='authenticator'&&sec.totp_enabled&&/^\d{6}$/.test(code))valid=authenticator.verify({token:code,secret:sec.totp_secret});if(method==='phone'&&sec.phone_enabled&&sec.phone_code_hash&&Date.now()<Number(sec.phone_code_expires))valid=await bcrypt.compare(code,sec.phone_code_hash);if(!valid){audit(payload.id,'mfa_failed',method);return res.status(401).json({error:'Invalid or expired verification code.'});}db.prepare('UPDATE security_settings SET phone_code_hash=NULL,phone_code_expires=NULL WHERE user_id=?').run(payload.id);const u=db.prepare('SELECT * FROM users WHERE id=?').get(payload.id);audit(payload.id,'mfa_success',method);res.json({token:tokenFor(u),user:publicUser(u)});}catch{res.status(401).json({error:'Your verification session expired. Sign in again.'});}});
app.get('/api/me',auth,(req,res)=>{const u=db.prepare('SELECT id,username,email,created_at FROM users WHERE id=?').get(req.user.id);res.json({user:{...u,...publicUser(u)}});});
app.get('/api/servers',auth,(req,res)=>{const rows=db.prepare(`SELECT s.id,s.name,s.owner_id,s.invite_code FROM servers s JOIN memberships m ON m.server_id=s.id WHERE m.user_id=? ORDER BY s.created_at`).all(req.user.id);res.json({servers:rows});});
app.post('/api/servers',auth,(req,res)=>{
  const name=String(req.body?.name||'').trim().slice(0,48); if(name.length<2)return res.status(400).json({error:'Server name must be at least 2 characters.'});
  const id=randomUUID(),invite_code=randomUUID().replaceAll('-','').slice(0,10); db.prepare('INSERT INTO servers VALUES(?,?,?,?,?)').run(id,name,req.user.id,invite_code,now()); db.prepare('INSERT INTO memberships(user_id,server_id,role) VALUES(?,?,?)').run(req.user.id,id,'owner');
  const channelId=randomUUID();db.prepare('INSERT INTO channels VALUES(?,?,?,?,?)').run(channelId,id,'general','text',now()); res.json({server:{id,name,owner_id:req.user.id,invite_code},channel:{id:channelId,name:'general',kind:'text'}});
});
app.post('/api/servers/join',auth,(req,res)=>{const code=String(req.body?.inviteCode||'').trim();const s=db.prepare('SELECT * FROM servers WHERE invite_code=?').get(code);if(!s)return res.status(404).json({error:'Invite not found.'});db.prepare('INSERT OR IGNORE INTO memberships(user_id,server_id,role) VALUES(?,?,?)').run(req.user.id,s.id,'member');res.json({server:{id:s.id,name:s.name,owner_id:s.owner_id,invite_code:s.invite_code}});});
app.get('/api/servers/:id/channels',auth,(req,res)=>{if(!db.prepare('SELECT 1 FROM memberships WHERE user_id=? AND server_id=?').get(req.user.id,req.params.id))return res.sendStatus(403);res.json({channels:db.prepare('SELECT id,name,kind FROM channels WHERE server_id=? ORDER BY created_at').all(req.params.id)});});
app.post('/api/servers/:id/channels',auth,(req,res)=>{if(!db.prepare('SELECT role FROM memberships WHERE user_id=? AND server_id=?').get(req.user.id,req.params.id)?.role.match(/owner|admin/))return res.sendStatus(403);const name=String(req.body?.name||'').trim().toLowerCase().replace(/[^a-z0-9-]/g,'-').slice(0,32);if(!name)return res.status(400).json({error:'Channel name required.'});const c={id:randomUUID(),name,kind:'text'};db.prepare('INSERT INTO channels VALUES(?,?,?,?,?)').run(c.id,req.params.id,c.name,c.kind,now());res.json({channel:c});});
app.get('/api/channels/:id/messages',auth,(req,res)=>{const c=db.prepare('SELECT server_id FROM channels WHERE id=?').get(req.params.id);if(!c||!db.prepare('SELECT 1 FROM memberships WHERE user_id=? AND server_id=?').get(req.user.id,c.server_id))return res.sendStatus(403);const messages=db.prepare(`SELECT m.id,m.content,m.created_at,u.id user_id,u.username FROM messages m JOIN users u ON u.id=m.user_id WHERE m.channel_id=? ORDER BY m.created_at DESC LIMIT 100`).all(req.params.id).reverse().map(m=>({...m,badges:publicUser(db.prepare('SELECT id,username,email FROM users WHERE id=?').get(m.user_id)).badges}));res.json({messages});});
app.post('/api/friends/request',auth,(req,res)=>{const username=String(req.body?.username||'').trim();const target=db.prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE').get(username);if(!target||target.id===req.user.id)return res.status(404).json({error:'User not found.'});try{db.prepare('INSERT INTO friendships VALUES(?,?,?,?,?)').run(randomUUID(),req.user.id,target.id,'pending',now());res.json({ok:true});}catch{res.status(409).json({error:'Friend request already exists.'});}});
app.get('/api/friends',auth,(req,res)=>{const rows=db.prepare(`SELECT f.id,f.status,u.id user_id,u.username,f.from_user FROM friendships f JOIN users u ON u.id=CASE WHEN f.from_user=? THEN f.to_user ELSE f.from_user END WHERE f.from_user=? OR f.to_user=?`).all(req.user.id,req.user.id,req.user.id);res.json({friends:rows});});
app.post('/api/friends/:id/accept',auth,(req,res)=>{const r=db.prepare("UPDATE friendships SET status='accepted' WHERE id=? AND to_user=? AND status='pending'").run(req.params.id,req.user.id);if(!r.changes)return res.sendStatus(404);res.json({ok:true});});

io.use((socket,next)=>{try{socket.user=jwt.verify(socket.handshake.auth?.token,JWT_SECRET);if(socket.user.scope!=='user')throw new Error('Invalid session scope');next();}catch{next(new Error('Unauthorized'));}});
io.on('connection',socket=>{
  let eventTimes=[];let lastMessage='';let lastMessageAt=0;
  socket.on('channel:join',channelId=>{const c=db.prepare('SELECT server_id FROM channels WHERE id=?').get(channelId);if(c&&db.prepare('SELECT 1 FROM memberships WHERE user_id=? AND server_id=?').get(socket.user.id,c.server_id))socket.join(`channel:${channelId}`);});
  socket.on('message:send',payload=>{const stamp=Date.now();eventTimes=eventTimes.filter(t=>stamp-t<10000);if(eventTimes.length>=8){audit(socket.user.id,'chat_rate_limited');return;}eventTimes.push(stamp);const channelId=String(payload?.channelId||'');const content=String(payload?.content||'').trim();if(content.length>2000||/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(content))return;if(content===lastMessage&&stamp-lastMessageAt<3000){audit(socket.user.id,'duplicate_message_blocked');return;}lastMessage=content;lastMessageAt=stamp;const c=db.prepare('SELECT server_id FROM channels WHERE id=?').get(channelId);if(!content||!c||!db.prepare('SELECT 1 FROM memberships WHERE user_id=? AND server_id=?').get(socket.user.id,c.server_id))return;const m={id:randomUUID(),channel_id:channelId,user_id:socket.user.id,content,created_at:now(),username:socket.user.username,badges:publicUser(db.prepare('SELECT id,username,email FROM users WHERE id=?').get(socket.user.id)).badges};db.prepare('INSERT INTO messages VALUES(?,?,?,?,?)').run(m.id,m.channel_id,m.user_id,m.content,m.created_at);io.to(`channel:${channelId}`).emit('message:new',m);});
  socket.on('typing',channelId=>{const c=db.prepare('SELECT server_id FROM channels WHERE id=?').get(String(channelId||''));if(c&&db.prepare('SELECT 1 FROM memberships WHERE user_id=? AND server_id=?').get(socket.user.id,c.server_id))socket.to(`channel:${channelId}`).emit('typing',socket.user.username);});
});

app.put('/api/profile',auth,(req,res)=>{
  const banner=String(req.body?.banner||'').trim();
  const color=String(req.body?.profileColor||'').trim();
  if(banner.length>5_500_000 || (banner && !/^(https:\/\/|data:image\/(png|jpeg|webp|gif);base64,)/i.test(banner))) return res.status(400).json({error:'Use an image URL or PNG/JPEG/WEBP/GIF image data.'});
  if(color && !/^#[0-9a-fA-F]{6}$/.test(color)) return res.status(400).json({error:'Profile color must be a six-digit hex color.'});
  db.prepare('INSERT OR IGNORE INTO profiles(user_id) VALUES(?)').run(req.user.id);
  db.prepare('UPDATE profiles SET banner=?,profile_color=? WHERE user_id=?').run(banner,color||'#5865f2',req.user.id);
  const u=db.prepare('SELECT id,username,email,created_at FROM users WHERE id=?').get(req.user.id);res.json({user:publicUser(u)});
});
app.get('/api/owner/users',auth,ownerOnly,(req,res)=>{
  const q=String(req.query.q||'').trim().slice(0,80);
  const rows=q?db.prepare('SELECT id,username,email FROM users WHERE username LIKE ? OR email LIKE ? ORDER BY created_at DESC LIMIT 50').all(`%${q}%`,`%${q}%`):db.prepare('SELECT id,username,email FROM users ORDER BY created_at DESC LIMIT 50').all();
  res.json({users:rows.map(u=>({...u,...publicUser(u)}))});
});
app.post('/api/owner/users/:id/grants',auth,ownerOnly,(req,res)=>{
  const target=db.prepare('SELECT id,username,email FROM users WHERE id=?').get(req.params.id);if(!target)return res.status(404).json({error:'User not found.'});
  const nitro=typeof req.body?.nitroPro==='boolean'?req.body.nitroPro:null;
  const badge=String(req.body?.badge||'');
  if(nitro!==null){db.prepare('UPDATE profiles SET nitro_pro=? WHERE user_id=?').run(nitro?1:0,target.id);}
  if(badge){if(!BADGES.includes(badge))return res.status(400).json({error:'Unknown badge.'});if(badge==='owner'&&target.email.toLowerCase()!==OWNER_EMAIL)return res.status(400).json({error:'The owner badge is reserved for the configured owner account.'});db.prepare('INSERT OR IGNORE INTO user_badges(user_id,badge,granted_at) VALUES(?,?,?)').run(target.id,badge,now());}
  if(req.body?.revokeBadge){db.prepare('DELETE FROM user_badges WHERE user_id=? AND badge=?').run(target.id,String(req.body.revokeBadge));}
  const entitlement=String(req.body?.entitlement||'').trim().toLowerCase().replace(/[^a-z0-9._-]/g,'-').slice(0,48);
  if(entitlement)db.prepare('INSERT OR IGNORE INTO user_entitlements(user_id,entitlement,granted_at) VALUES(?,?,?)').run(target.id,entitlement,now());
  const revokeEntitlement=String(req.body?.revokeEntitlement||'').trim().slice(0,48);
  if(revokeEntitlement)db.prepare('DELETE FROM user_entitlements WHERE user_id=? AND entitlement=?').run(target.id,revokeEntitlement);
  res.json({user:publicUser(target)});
});

server.listen(PORT,()=>console.log(`Shrapnelx API listening on port ${PORT}`));

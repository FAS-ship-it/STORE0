require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const DiscordStrategy = require('passport-discord').Strategy;

const {
  DISCORD_CLIENT_ID,
  DISCORD_CLIENT_SECRET,
  DISCORD_CALLBACK_URL,
  SESSION_SECRET,
  OWNER_DISCORD_ID,
} = process.env;

const app = express();
app.use(express.json());

// جلسات
app.use(session({
  secret: SESSION_SECRET || 'dev_secret',
  resave: false,
  saveUninitialized: false
}));

app.use(passport.initialize());
app.use(passport.session());

// --- "قاعدة بيانات" بسيطة بملف JSON ---
const DB_PATH = path.join(__dirname, 'db.json');
function readDB() {
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}
function writeDB(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), 'utf8');
}
function upsertUser(u) {
  const db = readDB();
  const idx = db.users.findIndex(x => x.id === u.id);
  if (idx >= 0) db.users[idx] = u; else db.users.push(u);
  writeDB(db);
  return u;
}
function getUser(id) {
  const db = readDB();
  return db.users.find(u => u.id === id);
}
function listUsers() {
  return readDB().users;
}
function listProducts() {
  return readDB().products;
}
function addProduct(p) {
  const db = readDB();
  db.products.push(p);
  writeDB(db);
  return p;
}
function setRole(discordId, role) {
  const db = readDB();
  const u = db.users.find(x => x.id === discordId);
  if (!u) return null;
  u.role = role;
  writeDB(db);
  return u;
}

// --- Discord OAuth2 ---
passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => done(null, getUser(id) || null));

passport.use(new DiscordStrategy({
  clientID: DISCORD_CLIENT_ID,
  clientSecret: DISCORD_CLIENT_SECRET,
  callbackURL: DISCORD_CALLBACK_URL,
  scope: ['identify']
}, (accessToken, refreshToken, profile, done) => {
  // الدور الافتراضي "user" إلا إذا كان OWNER
  const role = (profile.id === OWNER_DISCORD_ID) ? 'owner' : 'user';
  const user = {
    id: profile.id,
    username: profile.username,
    avatar: profile.avatar,
    role
  };
  upsertUser(user);
  return done(null, user);
}));

// --- Middleware أدوار ---
function ensureAuth(req, res, next) {
  if (req.isAuthenticated()) return next();
  return res.status(401).json({ error: 'Not authenticated' });
}
function ensureStoreOwner(req, res, next) {
  if (req.isAuthenticated() && (req.user.role === 'store_owner' || req.user.role === 'owner')) return next();
  return res.status(403).json({ error: 'Forbidden: store_owner required' });
}
function ensureOwner(req, res, next) {
  if (req.isAuthenticated() && req.user.role === 'owner') return next();
  return res.status(403).json({ error: 'Forbidden: owner required' });
}

// --- Auth Routes ---
app.get('/auth/discord', passport.authenticate('discord'));
app.get('/auth/discord/callback',
  passport.authenticate('discord', { failureRedirect: '/?login=failed' }),
  (req, res) => res.redirect('/')
);
app.post('/auth/logout', (req, res) => {
  req.logout(err => {
    if (err) return res.status(500).json({ error: 'Logout error' });
    res.json({ ok: true });
  });
});

// --- API ---
app.get('/api/me', (req, res) => {
  if (!req.isAuthenticated()) return res.json({ user: null });
  res.json({ user: req.user });
});

app.get('/api/products', (req, res) => {
  res.json({ products: listProducts() });
});

app.post('/api/products', ensureStoreOwner, (req, res) => {
  const { name, desc, img } = req.body || {};
  if (!name || !desc || !img) return res.status(400).json({ error: 'Missing fields' });
  const p = { id: 'p_' + Date.now(), name, desc, img };
  addProduct(p);
  res.json({ ok: true, product: p });
});

// فقط المالك يشوف المستخدمين ويمنح الرتب
app.get('/api/users', ensureOwner, (req, res) => {
  res.json({ users: listUsers() });
});

// منح رتبة راعي المتجر
app.post('/api/grant-store-owner', ensureOwner, (req, res) => {
  const { discordId } = req.body || {};
  if (!discordId) return res.status(400).json({ error: 'discordId required' });
  const updated = setRole(discordId, discordId === OWNER_DISCORD_ID ? 'owner' : 'store_owner');
  if (!updated) return res.status(404).json({ error: 'User not found (user must login at least once)' });
  res.json({ ok: true, user: updated });
});

// سحب رتبة وإرجاعه user
app.post('/api/revoke-store-owner', ensureOwner, (req, res) => {
  const { discordId } = req.body || {};
  if (!discordId) return res.status(400).json({ error: 'discordId required' });
  const updated = setRole(discordId, discordId === OWNER_DISCORD_ID ? 'owner' : 'user');
  if (!updated) return res.status(404).json({ error: 'User not found' });
  res.json({ ok: true, user: updated });
});

// ملفات الواجهة
app.use(express.static(path.join(__dirname, 'public')));

// تشغيل
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server running on http://localhost:' + PORT));

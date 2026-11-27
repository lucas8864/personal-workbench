// 个人工作台 — standalone server (Node built-ins only, no npm dependencies)
// v2.2: 待办事项级截止日期+完成日期 / 周汇总按事项时间汇总 + 本周完成清单
// v2.3.0: 三级角色（超级管理员/管理/普通用户）+ 任务按负责人隔离可见
const APP_VERSION = '2.3.1';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'workbench.db');
const ENV_PASSWORD = process.env.ADMIN_PASSWORD || null;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const GROUPS = ['waiting', 'done', 'stalled'];
const DEFAULT_LABELS = { waiting: '进行中', done: '已完成', stalled: '停滞中' };
const DEFAULT_COLORS = { waiting: '#ffb454', done: '#3ddc97', stalled: '#ff6b81' };
const PALETTE = ['#ffb454', '#3ddc97', '#ff6b81', '#6d7cff', '#38d6ff', '#c792ff', '#ffd93d', '#4ecdc4'];
const LOGIN_MAX_FAILS = 5;
const LOGIN_LOCK_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 30 * 86400 * 1000;
const MIN_PASSWORD_LEN = 8;
const CAPTCHA_ENABLED = process.env.LOGIN_CAPTCHA !== '0';
const captchas = new Map(); // id -> { hash, exp }
function makeCaptcha() {
  const chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 4; i++) code += chars[crypto.randomInt(chars.length)];
  const id = crypto.randomBytes(8).toString('hex');
  const now = Date.now();
  for (const [k, v] of captchas) if (v.exp < now) captchas.delete(k);
  captchas.set(id, { hash: crypto.createHash('sha256').update(code.toLowerCase()).digest('hex'), exp: now + 5 * 60 * 1000 });
  const rnd = (a, b) => a + Math.random() * (b - a);
  let svg = `<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40" viewBox="0 0 120 40">`;
  svg += `<rect width="120" height="40" fill="#eef1f8"/>`;
  for (let i = 0; i < 3; i++) {
    svg += `<line x1="${rnd(0, 120)}" y1="${rnd(0, 40)}" x2="${rnd(0, 120)}" y2="${rnd(0, 40)}" stroke="rgba(99,102,241,.35)" stroke-width="1"/>`;
  }
  for (let i = 0; i < 14; i++) {
    svg += `<circle cx="${rnd(2, 118)}" cy="${rnd(2, 38)}" r="1" fill="rgba(99,102,241,.4)"/>`;
  }
  code.split('').forEach((ch, i) => {
    const x = 16 + i * 26, y = rnd(24, 30), rot = rnd(-18, 18);
    svg += `<text x="${x}" y="${y}" font-size="22" font-family="monospace" font-weight="bold" fill="#3730a3" transform="rotate(${rot} ${x} ${y})">${ch}</text>`;
  });
  svg += '</svg>';
  return { id, svg };
}
function verifyCaptcha(id, input) {
  if (!CAPTCHA_ENABLED) return true;
  const entry = captchas.get(String(id || ''));
  captchas.delete(String(id || '')); // 一次性：无论对错都作废
  if (!entry || entry.exp < Date.now()) return false;
  const hash = crypto.createHash('sha256').update(String(input || '').trim().toLowerCase()).digest('hex');
  return hash === entry.hash;
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT '',
    group_key TEXT NOT NULL DEFAULT 'waiting',
    sort INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS todos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    sort INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS login_fails (
    ip TEXT PRIMARY KEY,
    fails INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    color TEXT NOT NULL DEFAULT '#6d7cff',
    sort INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    color TEXT NOT NULL DEFAULT '#6d7cff',
    sort INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
  );
`);

// ---- DB 迁移：tasks.due_date ----
const taskCols = db.prepare("PRAGMA table_info(tasks)").all().map(c => c.name);
if (!taskCols.includes('due_date')) db.exec("ALTER TABLE tasks ADD COLUMN due_date TEXT");

// ---- DB 迁移：sessions.token -> token_hash（旧会话作废，重新登录即可） ----
const sessCols = db.prepare("PRAGMA table_info(sessions)").all().map(c => c.name);
if (!sessCols.includes('token_hash')) {
  db.exec('DROP TABLE sessions');
  db.exec('CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL)');
}

// ---- 设置与密码 ----
function getSetting(key) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : null;
}
function setSetting(key, value) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
}
function hashPassword(pwd) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pwd, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function verifyPassword(pwd, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const calc = crypto.scryptSync(pwd, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(calc, 'hex'));
}
if (!getSetting('admin_password_hash')) {
  if (ENV_PASSWORD) {
    setSetting('admin_password_hash', hashPassword(ENV_PASSWORD));
    console.log('admin password initialized from ADMIN_PASSWORD env');
  } else {
    const generated = crypto.randomBytes(9).toString('base64url');
    setSetting('admin_password_hash', hashPassword(generated));
    console.log('==============================================================');
    console.log('未设置 ADMIN_PASSWORD，已生成随机初始管理员密码（仅显示一次）：');
    console.log('  admin / ' + generated);
    console.log('请立即登录并在「设置 -> 修改密码」中修改。');
    console.log('==============================================================');
  }
}

// ---- 多用户迁移：单密码 -> users 表（admin 账号沿用原密码） ----
if (db.prepare('SELECT COUNT(*) AS c FROM users').get().c === 0) {
  db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
    .run('admin', getSetting('admin_password_hash'), 'super', Date.now());
  console.log('admin user created from legacy password');
}
// sessions 增加 user_id（旧会话作废）
{
  const cols = db.prepare("PRAGMA table_info(sessions)").all().map(c => c.name);
  if (!cols.includes('user_id')) {
    db.exec('DROP TABLE sessions');
    db.exec('CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER, created_at INTEGER NOT NULL)');
  }
}

// ---- v2.3.0 三级角色迁移：admin->super，member->user；任务加负责人 owner ----
db.exec("UPDATE users SET role = 'super' WHERE role = 'admin'");
db.exec("UPDATE users SET role = 'user' WHERE role = 'member'");
{
  const cols = db.prepare("PRAGMA table_info(tasks)").all().map(c => c.name);
  if (!cols.includes('owner')) {
    db.exec("ALTER TABLE tasks ADD COLUMN owner TEXT NOT NULL DEFAULT ''");
    const firstSuper = db.prepare("SELECT username FROM users WHERE role = 'super' ORDER BY id LIMIT 1").get();
    if (firstSuper) db.prepare("UPDATE tasks SET owner = ? WHERE owner = ''").run(firstSuper.username);
  }
}

function audit(username, action, detail) {
  try {
    db.prepare('INSERT INTO audit_log (ts, username, action, detail) VALUES (?, ?, ?, ?)')
      .run(Date.now(), String(username || ''), action, String(detail || '').slice(0, 300));
  } catch (e) { /* 审计失败不阻断业务 */ }
}

// ---- 服务重启后旧 cookie 失效：启动时清空全部会话，需重新登录 ----
db.exec('DELETE FROM sessions');
console.log('sessions cleared on startup (old cookies invalidated)');

// ---- 环境变量密码一次性生效 ----
// 显式设置了 ADMIN_PASSWORD 时，首次启动把 admin 密码改为该值（覆盖自带数据的演示密码），
// 并写入标记 env_password_applied；之后启动不再覆盖，后台改的密码为准。
// 想再次用环境变量改密码：删除 settings 里的 env_password_applied 后重启。
if (process.env.ADMIN_PASSWORD && !getSetting('env_password_applied')) {
  const h = hashPassword(process.env.ADMIN_PASSWORD);
  db.prepare("UPDATE users SET password_hash = ? WHERE username = 'admin'").run(h);
  setSetting('admin_password_hash', h);
  setSetting('env_password_applied', '1');
  db.exec('DELETE FROM sessions');
  audit('system', 'env_password_applied', 'admin password set from ADMIN_PASSWORD env');
  console.log('admin password set from ADMIN_PASSWORD env (one-time)');
}
function logLine(obj) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), ...obj }));
}
function groupsList() {
  return db.prepare('SELECT id, label, color FROM groups ORDER BY sort, id').all();
}
function firstGroupId() {
  const g = db.prepare('SELECT id FROM groups ORDER BY sort, id LIMIT 1').get();
  return g ? g.id : null;
}
function validGroupId(id) {
  const n = Number(id);
  if (n && db.prepare('SELECT id FROM groups WHERE id = ?').get(n)) return n;
  return firstGroupId();
}

// ---- DB 迁移：固定三组 -> 动态分组表，tasks.group_key -> group_id ----
if (db.prepare('SELECT COUNT(*) AS c FROM groups').get().c === 0) {
  let labels = { ...DEFAULT_LABELS };
  try {
    const raw = getSetting('group_labels');
    if (raw) labels = { ...labels, ...JSON.parse(raw) };
  } catch (e) { /* ignore */ }
  const ins = db.prepare('INSERT INTO groups (label, color, sort) VALUES (?, ?, ?)');
  GROUPS.forEach((k, i) => ins.run(labels[k] || DEFAULT_LABELS[k], DEFAULT_COLORS[k], i));
}
const taskCols2 = db.prepare("PRAGMA table_info(tasks)").all().map(c => c.name);
if (!taskCols2.includes('group_id')) db.exec("ALTER TABLE tasks ADD COLUMN group_id INTEGER");
{
  const gl = groupsList();
  const byKey = {};
  GROUPS.forEach((k, i) => { if (gl[i]) byKey[k] = gl[i].id; });
  const orphan = db.prepare('SELECT id, group_key FROM tasks WHERE group_id IS NULL').all();
  const upd = db.prepare('UPDATE tasks SET group_id = ? WHERE id = ?');
  for (const t of orphan) upd.run(byKey[t.group_key] || firstGroupId(), t.id);
}

// ---- 分类（与分组独立的维度：内部/项目/研发/运维/测试…） ----
const DEFAULT_CATEGORIES = [
  ['内部', '#6d7cff'], ['项目', '#38d6ff'], ['研发', '#c792ff'], ['运维', '#4ecdc4'], ['测试', '#ffd93d'],
];
if (db.prepare('SELECT COUNT(*) AS c FROM categories').get().c === 0) {
  const ins = db.prepare('INSERT INTO categories (label, color, sort) VALUES (?, ?, ?)');
  DEFAULT_CATEGORIES.forEach(([label, color], i) => ins.run(label, color, i));
}
const taskCols3 = db.prepare("PRAGMA table_info(tasks)").all().map(c => c.name);
if (!taskCols3.includes('category_id')) db.exec("ALTER TABLE tasks ADD COLUMN category_id INTEGER");

// ---- 待办完成时间（用于周汇总） ----
const todoCols = db.prepare("PRAGMA table_info(todos)").all().map(c => c.name);
if (!todoCols.includes('done_at')) {
  db.exec("ALTER TABLE todos ADD COLUMN done_at INTEGER");
  db.prepare('UPDATE todos SET done_at = ? WHERE done = 1 AND done_at IS NULL').run(Date.now());
}
if (!todoCols.includes('due_date')) db.exec("ALTER TABLE todos ADD COLUMN due_date TEXT");
// ---- 任务内待办手动排序标记（默认按时间排序，手动调整后以手动顺序为准） ----
const taskCols4 = db.prepare("PRAGMA table_info(tasks)").all().map(c => c.name);
if (!taskCols4.includes('manual_order')) db.exec("ALTER TABLE tasks ADD COLUMN manual_order INTEGER NOT NULL DEFAULT 0");
if (!taskCols4.includes('color')) db.exec("ALTER TABLE tasks ADD COLUMN color TEXT NOT NULL DEFAULT ''");
function categoriesList() {
  return db.prepare('SELECT id, label, color FROM categories ORDER BY sort, id').all();
}
function validCategoryId(id) {
  const n = Number(id);
  if (n && db.prepare('SELECT id FROM categories WHERE id = ?').get(n)) return n;
  return null;
}

// ---- 自动备份 ----
const BACKUP_DIR = path.join(path.dirname(DB_PATH), 'backups');
function makeBackup(tag) {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  const name = `workbench-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}${String(d.getMilliseconds()).padStart(3, '0')}${tag ? '-' + tag : ''}.db`;
  db.exec(`VACUUM INTO '${path.join(BACKUP_DIR, name).replace(/'/g, "''")}'`);
  const files = fs.readdirSync(BACKUP_DIR).filter(f => f.endsWith('.db')).sort();
  while (files.length > 7) fs.unlinkSync(path.join(BACKUP_DIR, files.shift()));
  return name;
}
try { makeBackup('startup'); } catch (e) { console.error('startup backup failed', e.message); }
function pruneAudit() {
  try { db.prepare('DELETE FROM audit_log WHERE ts < ?').run(Date.now() - 180 * 86400 * 1000); } catch (e) { /* ignore */ }
}
pruneAudit();
setInterval(() => { try { makeBackup('auto'); } catch (e) { console.error('auto backup failed', e.message); } pruneAudit(); }, 24 * 3600 * 1000);

// ---- 到期提醒（webhook：企业微信/钉钉文本消息） ----
function todayStr(d = new Date()) {
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
async function sendWebhook(content) {
  const url = getSetting('webhook_url');
  if (!url) return { ok: false, error: '未配置 webhook 地址' };
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ msgtype: 'text', text: { content } }),
    });
    return { ok: r.ok, status: r.status };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}
async function checkReminders(force) {
  const today = todayStr();
  if (!force && getSetting('reminder_last_date') === today) return { sent: false, reason: 'today already checked' };
  const tasks = db.prepare('SELECT * FROM tasks WHERE due_date IS NOT NULL').all();
  const lines = [];
  for (const t of tasks) {
    const todos = db.prepare('SELECT done FROM todos WHERE task_id = ?').all(t.id);
    const allDone = todos.length > 0 && todos.every(x => x.done);
    if (allDone) continue;
    if (t.due_date < today) lines.push(`【已逾期】${t.title}（截止 ${t.due_date}${t.owner ? '，负责人 ' + t.owner : ''}）`);
    else if (t.due_date === today) lines.push(`【今日到期】${t.title}${t.owner ? '（负责人 ' + t.owner + '）' : ''}`);
  }
  const dueTodos = db.prepare(
    'SELECT td.text, td.due_date, t.title AS task_title FROM todos td JOIN tasks t ON t.id = td.task_id WHERE td.done = 0 AND td.due_date IS NOT NULL AND td.due_date <= ?'
  ).all(today);
  for (const td of dueTodos) {
    lines.push(td.due_date < today ? `【事项逾期】${td.task_title} · ${td.text}（截止 ${td.due_date}）` : `【事项今日到期】${td.task_title} · ${td.text}`);
  }
  if (!lines.length) { setSetting('reminder_last_date', today); return { sent: false, reason: 'nothing due' }; }
  const content = '个人工作台到期提醒\n' + lines.join('\n');
  const r = await sendWebhook(content);
  // 发送成功才记日期；失败不记，下一轮检查自动重试
  if (r.ok) { setSetting('reminder_last_date', today); audit('system', 'reminder_sent', lines.length + ' 条'); logLine({ event: 'reminder_sent', count: lines.length }); }
  return { sent: r.ok, count: lines.length, error: r.error };
}
setInterval(() => { checkReminders(false).catch(e => console.error('reminder check failed', e.message)); }, 3600 * 1000);

// ---- 种子数据（仅空库时写入） ----
function seed() {
  const n = db.prepare('SELECT COUNT(*) AS c FROM tasks').get().c;
  if (n > 0) return;
  const day = (n) => { const d = new Date(); d.setDate(d.getDate() + n); return d.toISOString().slice(0, 10); };
  const seedData = [
    ['产品发布准备', '示例任务：新版本上线前的检查清单', 'waiting', day(3), [
      ['整理更新日志', 1, null], ['完成回归测试', 0, day(1)], ['准备发布公告', 0, day(2)], ['灰度发布并观察', 0, day(3)]]],
    ['学习计划', '示例任务：季度技能提升', 'waiting', day(14), [
      ['读完一本技术书', 0, day(10)], ['完成在线课程第一章', 1, null], ['写一篇学习笔记', 0, day(7)]]],
    ['家庭旅行筹备', '示例任务：假期出行安排', 'waiting', day(21), [
      ['订机票和酒店', 0, day(5)], ['列行李清单', 0, null], ['查当地天气和交通', 0, day(18)]]],
    ['健身打卡', '示例任务：保持每周三次运动', 'waiting', null, [
      ['周一：跑步 5 公里', 1, null], ['周三：力量训练', 0, day(2)], ['周五：游泳', 0, day(4)]]],
    ['季度复盘', '示例任务：整理本季度完成情况', 'done', day(-5), [
      ['汇总完成事项', 1, null], ['写复盘文档', 1, null], ['定下季度目标', 1, null]]],
    ['整理书房', '示例任务：一次性的小任务示例', 'stalled', day(-1), [
      ['清理桌面', 0, day(-1)], ['归档旧文件', 0, null]]],
  ];
  const gl = groupsList();
  const byKey = {};
  GROUPS.forEach((k, i) => { if (gl[i]) byKey[k] = gl[i].id; });
  const insTask = db.prepare('INSERT INTO tasks (title, status, group_key, sort, group_id, owner, due_date) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const insTodo = db.prepare('INSERT INTO todos (task_id, text, done, sort, due_date) VALUES (?, ?, ?, ?, ?)');
  seedData.forEach(([title, status, group, due, todos], i) => {
    const id = insTask.run(title, status, group, i, byKey[group] || firstGroupId(), 'admin', due).lastInsertRowid;
    todos.forEach(([text, done, tdue], j) => insTodo.run(id, text, done, j, tdue));
  });
  console.log('seeded', seedData.length, 'tasks');
}
seed();

// ---- 角色可见范围：super 全部；manager 自己+普通用户；user 仅自己 ----
function visibleOwners(user) {
  if (!user || user.role === 'super') return null;
  if (user.role === 'manager') {
    const us = db.prepare("SELECT username FROM users WHERE role = 'user'").all().map(r => r.username);
    return [user.username, ...us];
  }
  return [user.username];
}
function canSeeTask(user, task) {
  if (!task) return false;
  const owners = visibleOwners(user);
  return owners === null || owners.includes(task.owner || '');
}
function assignableUsers(user) {
  if (user.role === 'super') return db.prepare('SELECT username, role FROM users ORDER BY id').all();
  if (user.role === 'manager') {
    return [{ username: user.username, role: 'manager' },
      ...db.prepare("SELECT username, role FROM users WHERE role = 'user' ORDER BY id").all()];
  }
  return [{ username: user.username, role: 'user' }];
}
function validOwner(user, wanted) {
  const w = String(wanted || '').trim();
  if (!w) return user.username;
  return assignableUsers(user).some(u => u.username === w) ? w : user.username;
}

function board(user) {
  const owners = visibleOwners(user);
  let tasks = db.prepare('SELECT * FROM tasks ORDER BY sort, id').all();
  if (owners !== null) tasks = tasks.filter(t => owners.includes(t.owner || ''));
  const todos = db.prepare('SELECT * FROM todos ORDER BY sort, id').all();
  const byTask = new Map();
  for (const t of todos) {
    if (!byTask.has(t.task_id)) byTask.set(t.task_id, []);
    byTask.get(t.task_id).push({ id: t.id, text: t.text, done: !!t.done, doneAt: t.done_at || null, dueDate: t.due_date || '', _sort: t.sort });
  }
  // 待办排序：默认按截止时间（无日期排最后），手动调整过的任务按手动顺序
  for (const t of tasks) {
    const list = byTask.get(t.id);
    if (!list) continue;
    if (!t.manual_order) {
      list.sort((a, b) => {
        const da = a.dueDate || '9999-12-31', db2 = b.dueDate || '9999-12-31';
        if (da !== db2) return da < db2 ? -1 : 1;
        return a._sort - b._sort || a.id - b.id;
      });
    }
    for (const td of list) delete td._sort;
  }
  return {
    groups: groupsList(),
    categories: categoriesList(),
    tasks: tasks.map(t => ({
      id: t.id, title: t.title, status: t.status, groupId: t.group_id,
      categoryId: t.category_id || null,
      dueDate: t.due_date || '',
      color: t.color || '',
      owner: t.owner || '',
      manualOrder: !!t.manual_order,
      todos: byTask.get(t.id) || [],
    })),
  };
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req, limit = 1e6) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > limit) req.destroy(); });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function sessionToken(req) {
  const m = (req.headers.cookie || '').match(/wb_session=([a-f0-9]+)/);
  return m ? m[1] : null;
}
function currentUser(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    const apiToken = getSetting('api_token');
    if (apiToken) {
      const given = Buffer.from(auth.slice(7));
      const expected = Buffer.from(apiToken);
      if (given.length === expected.length && crypto.timingSafeEqual(given, expected)) {
        return { id: 0, username: 'api', role: 'super' };
      }
    }
    return null;
  }
  const token = sessionToken(req);
  if (!token) return null;
  const sess = db.prepare('SELECT user_id, created_at FROM sessions WHERE token_hash = ?').get(tokenHash(token));
  if (!sess || !sess.user_id) return null;
  if (Date.now() - sess.created_at > SESSION_TTL_MS) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash(token));
    return null;
  }
  const u = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(sess.user_id);
  return u || null;
}
function authed(req) { return !!currentUser(req); }
function clientIp(req) {
  // 默认不信任 X-Forwarded-For（可伪造，会绕过登录锁定）；
  // 部署在可信反向代理（nginx/Caddy/Cloudflare Tunnel）之后时设 TRUST_PROXY=1 才采信。
  if (TRUST_PROXY) {
    const fwd = req.headers['x-forwarded-for'];
    if (fwd) return String(fwd).split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

const INDEX_PATH = path.join(__dirname, 'public', 'index.html');
let indexCache = fs.readFileSync(INDEX_PATH);
let indexMtime = fs.statSync(INDEX_PATH).mtimeMs;
function indexHtml() {
  try {
    const m = fs.statSync(INDEX_PATH).mtimeMs;
    if (m !== indexMtime) { indexCache = fs.readFileSync(INDEX_PATH); indexMtime = m; }
  } catch (e) { /* 读不到就用缓存 */ }
  return indexCache;
}

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'");
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  try {
    if (p === '/' || p === '/index.html') {
      const buf = indexHtml();
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': buf.length });
      return res.end(buf);
    }
    if (p === '/healthz') return json(res, 200, { ok: true, version: APP_VERSION });

    if (p === '/api/captcha' && req.method === 'GET') {
      if (!CAPTCHA_ENABLED) return json(res, 200, { enabled: false });
      const { id, svg } = makeCaptcha();
      return json(res, 200, { enabled: true, id, svg });
    }

    if (p === '/api/login' && req.method === 'POST') {
      const { username, password, captchaId, captcha } = await readBody(req);
      if (!verifyCaptcha(captchaId, captcha)) {
        return json(res, 400, { error: '验证码不正确，请重新输入' });
      }
      const uname = String(username || 'admin').trim() || 'admin';
      const ip = clientIp(req) + '|' + uname;
      const row = db.prepare('SELECT fails, locked_until FROM login_fails WHERE ip = ?').get(ip);
      const now = Date.now();
      if (row && row.locked_until > now) {
        const mins = Math.ceil((row.locked_until - now) / 60000);
        return json(res, 429, { error: `尝试次数过多，已锁定，请 ${mins} 分钟后再试` });
      }
      const user = db.prepare('SELECT * FROM users WHERE username = ?').get(uname);
      if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
        const fails = (row ? row.fails : 0) + 1;
        const lockedUntil = fails >= LOGIN_MAX_FAILS ? now + LOGIN_LOCK_MS : 0;
        db.prepare('INSERT INTO login_fails (ip, fails, locked_until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until')
          .run(ip, fails >= LOGIN_MAX_FAILS ? 0 : fails, lockedUntil);
        audit(uname, 'login_fail', clientIp(req));
        if (lockedUntil) return json(res, 429, { error: '尝试次数过多，已锁定 10 分钟' });
        return json(res, 401, { error: `用户名或密码不正确（还可尝试 ${LOGIN_MAX_FAILS - fails} 次）` });
      }
      db.prepare('DELETE FROM login_fails WHERE ip = ?').run(ip);
      const token = crypto.randomBytes(24).toString('hex');
      db.prepare('INSERT INTO sessions (token_hash, user_id, created_at) VALUES (?, ?, ?)').run(tokenHash(token), user.id, now);
      audit(user.username, 'login', clientIp(req));
      logLine({ event: 'login', user: user.username });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': 11,
        'Set-Cookie': `wb_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${30 * 86400}`,
      });
      return res.end('{"ok":true}');
    }
    if (p === '/api/logout' && req.method === 'POST') {
      const token = sessionToken(req);
      if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash(token));
      res.writeHead(200, { 'Content-Length': 11, 'Set-Cookie': 'wb_session=; HttpOnly; Path=/; Max-Age=0' });
      return res.end('{"ok":true}');
    }
    if (!p.startsWith('/api/')) return json(res, 404, { error: 'not found' });
    const user = currentUser(req);
    if (!user) return json(res, 401, { error: 'unauthorized' });
    const isSuper = user.role === 'super';
    const superOnly = () => { if (!isSuper) { json(res, 403, { error: '需要超级管理员权限' }); return true; } return false; };

    if (p === '/api/me' && req.method === 'GET') {
      return json(res, 200, {
        username: user.username, role: user.role, version: APP_VERSION,
        siteName: getSetting('site_name') || '个人工作台',
        theme: getSetting('theme') || 'light',
      });
    }

    if (p === '/api/settings/appearance' && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const name = String(b.siteName || '').trim().slice(0, 30);
      const theme = b.theme === 'light' ? 'light' : 'dark';
      if (!name) return json(res, 400, { error: '工作台名称不能为空' });
      setSetting('site_name', name);
      setSetting('theme', theme);
      audit(user.username, 'appearance_update', name + ' / ' + theme);
      return json(res, 200, { ok: true, siteName: name, theme });
    }

    if (p === '/api/board' && req.method === 'GET') return json(res, 200, board(user));

    if (p === '/api/change-password' && req.method === 'POST') {
      const b = await readBody(req);
      const me = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
      if (!me) return json(res, 400, { error: 'API Token 不能改密码' });
      if (!verifyPassword(String(b.oldPassword || ''), me.password_hash)) {
        return json(res, 400, { error: '原密码不正确' });
      }
      const np = String(b.newPassword || '');
      if (np.length < MIN_PASSWORD_LEN) return json(res, 400, { error: `新密码至少 ${MIN_PASSWORD_LEN} 位` });
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(np), me.id);
      if (me.username === 'admin') setSetting('admin_password_hash', db.prepare('SELECT password_hash FROM users WHERE id = ?').get(me.id).password_hash);
      // 该用户其他会话全部失效，当前会话保留
      const cur = tokenHash(sessionToken(req));
      db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(me.id, cur);
      audit(user.username, 'change_password', '');
      return json(res, 200, { ok: true });
    }

    // ---- 用户管理（超级管理员） ----
    if (p === '/api/assignable-users' && req.method === 'GET') {
      return json(res, 200, { users: assignableUsers(user) });
    }
    if (p === '/api/users' && req.method === 'GET') {
      if (superOnly()) return;
      const rows = db.prepare('SELECT id, username, role, created_at FROM users ORDER BY id').all();
      return json(res, 200, { users: rows });
    }
    if (p === '/api/users' && req.method === 'POST') {
      if (superOnly()) return;
      const b = await readBody(req);
      const uname = String(b.username || '').trim().slice(0, 30);
      const pwd = String(b.password || '');
      const roleMap = { super: 'super', manager: 'manager', user: 'user', admin: 'super', member: 'user' };
      const role = roleMap[b.role] || 'user';
      if (!uname) return json(res, 400, { error: '用户名不能为空' });
      if (pwd.length < MIN_PASSWORD_LEN) return json(res, 400, { error: `密码至少 ${MIN_PASSWORD_LEN} 位` });
      if (db.prepare('SELECT id FROM users WHERE username = ?').get(uname)) return json(res, 400, { error: '用户名已存在' });
      const id = db.prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
        .run(uname, hashPassword(pwd), role, Date.now()).lastInsertRowid;
      audit(user.username, 'user_create', uname + ' (' + role + ')');
      return json(res, 200, { id });
    }
    const userMatch = p.match(/^\/api\/users\/(\d+)$/);
    if (userMatch && req.method === 'DELETE') {
      if (superOnly()) return;
      const target = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(userMatch[1]));
      if (!target) return json(res, 404, { error: '用户不存在' });
      if (target.id === user.id) return json(res, 400, { error: '不能删除自己' });
      if (target.role === 'super' && db.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'super'").get().c <= 1) {
        return json(res, 400, { error: '至少保留一个超级管理员' });
      }
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
      db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
      audit(user.username, 'user_delete', target.username);
      return json(res, 200, { ok: true });
    }
    const userRole = p.match(/^\/api\/users\/(\d+)\/role$/);
    if (userRole && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const roleMap = { super: 'super', manager: 'manager', user: 'user' };
      const role = roleMap[b.role];
      if (!role) return json(res, 400, { error: '角色不正确' });
      const target = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(userRole[1]));
      if (!target) return json(res, 404, { error: '用户不存在' });
      if (target.role === 'super' && role !== 'super' &&
          db.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'super'").get().c <= 1) {
        return json(res, 400, { error: '至少保留一个超级管理员' });
      }
      db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, target.id);
      audit(user.username, 'user_role', target.username + ' -> ' + role);
      return json(res, 200, { ok: true });
    }
    const userPwd = p.match(/^\/api\/users\/(\d+)\/password$/);
    if (userPwd && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const pwd = String(b.password || '');
      if (pwd.length < MIN_PASSWORD_LEN) return json(res, 400, { error: `密码至少 ${MIN_PASSWORD_LEN} 位` });
      const target = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(userPwd[1]));
      if (!target) return json(res, 404, { error: '用户不存在' });
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(pwd), target.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
      audit(user.username, 'user_reset_password', target.username);
      return json(res, 200, { ok: true });
    }

    // ---- 审计日志（管理员） ----
    if (p === '/api/audit' && req.method === 'GET') {
      if (superOnly()) return;
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 50));
      const q = (url.searchParams.get('q') || '').trim();
      // 日期搜索：2026-11-27（单日）/ 2026-11（整月）/ 11-27（当年），斜杠写法等价
      let dateRange = null;
      const dq = q.replace(/\//g, '-');
      let m;
      if ((m = dq.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/))) {
        const start = new Date(+m[1], +m[2] - 1, +m[3]).getTime();
        dateRange = [start, start + 86400 * 1000];
      } else if ((m = dq.match(/^(\d{4})-(\d{1,2})$/))) {
        const start = new Date(+m[1], +m[2] - 1, 1).getTime();
        const end = new Date(+m[1], +m[2], 1).getTime();
        dateRange = [start, end];
      } else if ((m = dq.match(/^(\d{1,2})-(\d{1,2})$/))) {
        const start = new Date(new Date().getFullYear(), +m[1] - 1, +m[2]).getTime();
        dateRange = [start, start + 86400 * 1000];
      }
      let rows;
      if (dateRange) {
        rows = db.prepare('SELECT ts, username, action, detail FROM audit_log WHERE ts >= ? AND ts < ? ORDER BY id DESC LIMIT ?')
          .all(dateRange[0], dateRange[1], limit);
      } else if (q) {
        const like = '%' + q.replace(/[\\%_]/g, c => '\\' + c) + '%';
        rows = db.prepare("SELECT ts, username, action, detail FROM audit_log WHERE username LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT ?")
          .all(like, like, like, limit);
      } else {
        rows = db.prepare('SELECT ts, username, action, detail FROM audit_log ORDER BY id DESC LIMIT ?').all(limit);
      }
      return json(res, 200, { items: rows });
    }

    if (p === '/api/groups' && req.method === 'POST') {
      if (superOnly()) return;
      const b = await readBody(req);
      const label = String(b.label || '').trim().slice(0, 20);
      if (!label) return json(res, 400, { error: '分组名不能为空' });
      const count = db.prepare('SELECT COUNT(*) AS c FROM groups').get().c;
      const color = /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : PALETTE[count % PALETTE.length];
      const maxSort = db.prepare('SELECT COALESCE(MAX(sort), -1) AS m FROM groups').get().m;
      const id = db.prepare('INSERT INTO groups (label, color, sort) VALUES (?, ?, ?)').run(label, color, maxSort + 1).lastInsertRowid;
      return json(res, 200, { id, label, color });
    }

    const groupMatch = p.match(/^\/api\/groups\/(\d+)$/);
    if (groupMatch && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const g = db.prepare('SELECT * FROM groups WHERE id = ?').get(Number(groupMatch[1]));
      if (!g) return json(res, 404, { error: '分组不存在' });
      const label = String(b.label || '').trim().slice(0, 20) || g.label;
      const color = /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : g.color;
      db.prepare('UPDATE groups SET label = ?, color = ? WHERE id = ?').run(label, color, g.id);
      return json(res, 200, { ok: true });
    }
    if (groupMatch && req.method === 'DELETE') {
      if (superOnly()) return;
      const gid = Number(groupMatch[1]);
      const all = groupsList();
      if (all.length <= 1) return json(res, 400, { error: '至少保留一个分组' });
      const target = all.find(g => g.id !== gid);
      db.prepare('UPDATE tasks SET group_id = ? WHERE group_id = ?').run(target.id, gid);
      db.prepare('DELETE FROM groups WHERE id = ?').run(gid);
      return json(res, 200, { ok: true, movedTo: target.label });
    }

    if (p === '/api/categories' && req.method === 'POST') {
      if (superOnly()) return;
      const b = await readBody(req);
      const label = String(b.label || '').trim().slice(0, 20);
      if (!label) return json(res, 400, { error: '分类名不能为空' });
      const count = db.prepare('SELECT COUNT(*) AS c FROM categories').get().c;
      const color = /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : PALETTE[count % PALETTE.length];
      const maxSort = db.prepare('SELECT COALESCE(MAX(sort), -1) AS m FROM categories').get().m;
      const id = db.prepare('INSERT INTO categories (label, color, sort) VALUES (?, ?, ?)').run(label, color, maxSort + 1).lastInsertRowid;
      return json(res, 200, { id, label, color });
    }

    const catMatch = p.match(/^\/api\/categories\/(\d+)$/);
    if (catMatch && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const c = db.prepare('SELECT * FROM categories WHERE id = ?').get(Number(catMatch[1]));
      if (!c) return json(res, 404, { error: '分类不存在' });
      const label = String(b.label || '').trim().slice(0, 20) || c.label;
      const color = /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : c.color;
      db.prepare('UPDATE categories SET label = ?, color = ? WHERE id = ?').run(label, color, c.id);
      return json(res, 200, { ok: true });
    }
    if (catMatch && req.method === 'DELETE') {
      if (superOnly()) return;
      const cid = Number(catMatch[1]);
      db.prepare('UPDATE tasks SET category_id = NULL WHERE category_id = ?').run(cid);
      db.prepare('DELETE FROM categories WHERE id = ?').run(cid);
      return json(res, 200, { ok: true });
    }

    if (p === '/api/export.csv' && req.method === 'GET') {
      const labelOf = {};
      groupsList().forEach(g => { labelOf[g.id] = g.label; });
      const catOf = {};
      categoriesList().forEach(c => { catOf[c.id] = c.label; });
      const rows = [['任务', '负责人', '分组', '分类', '状态', '截止日期', '待办', '已完成']];
      const data = board(user);
      for (const t of data.tasks) {
        if (!t.todos.length) rows.push([t.title, t.owner || '', labelOf[t.groupId] || '', catOf[t.categoryId] || '', t.status, t.dueDate, '', '']);
        for (const td of t.todos) rows.push([t.title, t.owner || '', labelOf[t.groupId] || '', catOf[t.categoryId] || '', t.status, t.dueDate, td.text, td.done ? '是' : '否']);
      }
      const csv = '﻿' + rows.map(r => r.map(c => '"' + String(c ?? '').replace(/"/g, '""') + '"').join(',')).join('\r\n');
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Length': Buffer.byteLength(csv),
        'Content-Disposition': 'attachment; filename="workbench.csv"',
      });
      return res.end(csv);
    }

    if (p === '/api/backup' && req.method === 'POST') {
      if (superOnly()) return;
      const name = makeBackup('manual');
      audit(user.username, 'backup', name);
      return json(res, 200, { ok: true, name });
    }
    if (p === '/api/backups' && req.method === 'GET') {
      if (superOnly()) return;
      fs.mkdirSync(BACKUP_DIR, { recursive: true });
      const files = fs.readdirSync(BACKUP_DIR).filter(f => f.endsWith('.db')).sort().reverse()
        .map(f => ({ name: f, size: fs.statSync(path.join(BACKUP_DIR, f)).size }));
      return json(res, 200, { backups: files });
    }
    const dl = p.match(/^\/api\/backups\/([\w.-]+)$/);
    if (dl && req.method === 'GET') {
      if (superOnly()) return;
      const file = path.join(BACKUP_DIR, path.basename(dl[1]));
      if (!fs.existsSync(file)) return json(res, 404, { error: '备份不存在' });
      const buf = fs.readFileSync(file);
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': buf.length,
        'Content-Disposition': `attachment; filename="${path.basename(file)}"`,
      });
      return res.end(buf);
    }

    if (p === '/api/tasks' && req.method === 'POST') {
      const b = await readBody(req);
      if (!b.title) return json(res, 400, { error: '标题不能为空' });
      const gid = validGroupId(b.groupId);
      const cid = validCategoryId(b.categoryId);
      const maxSort = db.prepare('SELECT COALESCE(MAX(sort), -1) AS m FROM tasks').get().m;
      const due = /^\d{4}-\d{2}-\d{2}$/.test(b.dueDate || '') ? b.dueDate : null;
      const color = /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : '';
      const owner = validOwner(user, b.owner);
      const id = db.prepare('INSERT INTO tasks (title, status, group_key, sort, due_date, group_id, category_id, color, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(String(b.title), String(b.status || ''), 'waiting', maxSort + 1, due, gid, cid, color, owner).lastInsertRowid;
      audit(user.username, 'task_create', String(b.title) + '（负责人 ' + owner + '）');
      return json(res, 200, { id });
    }

    const move = p.match(/^\/api\/tasks\/(\d+)\/move$/);
    if (move && req.method === 'POST') {
      const b = await readBody(req);
      const id = Number(move[1]);
      const task = db.prepare('SELECT * FROM tasks WHERE id = ?').get(id);
      if (!task) return json(res, 404, { error: '任务不存在' });
      if (!canSeeTask(user, task)) return json(res, 403, { error: '无权操作该任务' });
      // 按页面视觉顺序（分组顺序 -> 组内顺序）整体移动，可跨分组；只在可见范围内重排
      const owners = visibleOwners(user);
      let flat = db.prepare(
        'SELECT t.id, t.group_id, t.owner FROM tasks t JOIN groups g ON g.id = t.group_id ORDER BY g.sort, g.id, t.sort, t.id'
      ).all();
      if (owners !== null) flat = flat.filter(s => owners.includes(s.owner || ''));
      const idx = flat.findIndex(s => s.id === id);
      const swapIdx = b.dir === 'up' ? idx - 1 : idx + 1;
      if (swapIdx < 0 || swapIdx >= flat.length) return json(res, 200, { ok: true });
      const counts = {};
      for (const s of flat) counts[s.group_id] = (counts[s.group_id] || 0) + 1;
      [flat[idx], flat[swapIdx]] = [flat[swapIdx], flat[idx]];
      const groupOrder = db.prepare('SELECT id FROM groups ORDER BY sort, id').all().map(g => g.id);
      let pos = 0;
      const upd = db.prepare('UPDATE tasks SET sort = ?, group_id = ? WHERE id = ?');
      for (const gid of groupOrder) {
        const n = counts[gid] || 0;
        for (let i = 0; i < n; i++, pos++) upd.run(pos, gid, flat[pos].id);
      }
      return json(res, 200, { ok: true });
    }

    const taskMatch = p.match(/^\/api\/tasks\/(\d+)$/);
    if (taskMatch && req.method === 'PUT') {
      const existing = db.prepare('SELECT * FROM tasks WHERE id = ?').get(Number(taskMatch[1]));
      if (!existing) return json(res, 404, { error: '任务不存在' });
      if (!canSeeTask(user, existing)) return json(res, 403, { error: '无权操作该任务' });
      const b = await readBody(req);
      const gid = validGroupId(b.groupId);
      const cid = validCategoryId(b.categoryId);
      const due = /^\d{4}-\d{2}-\d{2}$/.test(b.dueDate || '') ? b.dueDate : null;
      const color = b.color === undefined ? null : (/^#[0-9a-fA-F]{6}$/.test(b.color) ? b.color : '');
      const owner = b.owner === undefined ? existing.owner : validOwner(user, b.owner);
      db.prepare('UPDATE tasks SET title = ?, status = ?, group_id = ?, category_id = ?, due_date = ?, color = COALESCE(?, color), owner = ? WHERE id = ?')
        .run(String(b.title || ''), String(b.status || ''), gid, cid, due, color, owner, Number(taskMatch[1]));
      audit(user.username, 'task_update', String(b.title || ''));
      return json(res, 200, { ok: true });
    }
    if (taskMatch && req.method === 'DELETE') {
      const t = db.prepare('SELECT * FROM tasks WHERE id = ?').get(Number(taskMatch[1]));
      if (!t) return json(res, 404, { error: '任务不存在' });
      if (!canSeeTask(user, t)) return json(res, 403, { error: '无权操作该任务' });
      db.prepare('DELETE FROM todos WHERE task_id = ?').run(Number(taskMatch[1]));
      db.prepare('DELETE FROM tasks WHERE id = ?').run(Number(taskMatch[1]));
      audit(user.username, 'task_delete', t.title);
      return json(res, 200, { ok: true });
    }

    const todoAdd = p.match(/^\/api\/tasks\/(\d+)\/todos$/);
    if (todoAdd && req.method === 'POST') {
      const parent = db.prepare('SELECT * FROM tasks WHERE id = ?').get(Number(todoAdd[1]));
      if (!parent) return json(res, 404, { error: '任务不存在' });
      if (!canSeeTask(user, parent)) return json(res, 403, { error: '无权操作该任务' });
      const b = await readBody(req);
      if (!b.text) return json(res, 400, { error: '待办不能为空' });
      const taskId = Number(todoAdd[1]);
      const maxSort = db.prepare('SELECT COALESCE(MAX(sort), -1) AS m FROM todos WHERE task_id = ?').get(taskId).m;
      const due = /^\d{4}-\d{2}-\d{2}$/.test(b.dueDate || '') ? b.dueDate : null;
      const id = db.prepare('INSERT INTO todos (task_id, text, done, sort, due_date) VALUES (?, ?, 0, ?, ?)')
        .run(taskId, String(b.text), maxSort + 1, due).lastInsertRowid;
      return json(res, 200, { id });
    }

    const todoMove = p.match(/^\/api\/todos\/(\d+)\/move$/);
    if (todoMove && req.method === 'POST') {
      const b = await readBody(req);
      const tid = Number(todoMove[1]);
      const td = db.prepare('SELECT * FROM todos WHERE id = ?').get(tid);
      if (!td) return json(res, 404, { error: '待办不存在' });
      if (!canSeeTask(user, db.prepare('SELECT * FROM tasks WHERE id = ?').get(td.task_id))) return json(res, 403, { error: '无权操作该任务' });
      const task = db.prepare('SELECT manual_order FROM tasks WHERE id = ?').get(td.task_id);
      let list = db.prepare('SELECT id, sort, due_date FROM todos WHERE task_id = ? ORDER BY sort, id').all(td.task_id);
      if (task && !task.manual_order) {
        list.sort((a, c) => {
          const da = a.due_date || '9999-12-31', dc = c.due_date || '9999-12-31';
          if (da !== dc) return da < dc ? -1 : 1;
          return a.sort - c.sort || a.id - c.id;
        });
      }
      const idx = list.findIndex(x => x.id === tid);
      const swapIdx = b.dir === 'up' ? idx - 1 : idx + 1;
      if (swapIdx < 0 || swapIdx >= list.length) return json(res, 200, { ok: true });
      [list[idx], list[swapIdx]] = [list[swapIdx], list[idx]];
      const upd = db.prepare('UPDATE todos SET sort = ? WHERE id = ?');
      list.forEach((x, i) => upd.run((i + 1) * 10, x.id));
      db.prepare('UPDATE tasks SET manual_order = 1 WHERE id = ?').run(td.task_id);
      return json(res, 200, { ok: true });
    }

    const todoMatch = p.match(/^\/api\/todos\/(\d+)$/);
    if (todoMatch && req.method === 'PUT') {
      const row0 = db.prepare('SELECT * FROM todos WHERE id = ?').get(Number(todoMatch[1]));
      if (!row0) return json(res, 404, { error: '待办不存在' });
      if (!canSeeTask(user, db.prepare('SELECT * FROM tasks WHERE id = ?').get(row0.task_id))) return json(res, 403, { error: '无权操作该任务' });
      const b = await readBody(req);
      const due = /^\d{4}-\d{2}-\d{2}$/.test(b.dueDate || '') ? b.dueDate : null;
      const tid = Number(todoMatch[1]);
      const row = db.prepare('SELECT done, done_at FROM todos WHERE id = ?').get(tid);
      // 完成日期可手动修正（历史事项补录时用）
      let doneAt = row ? row.done_at : null;
      if (row && row.done && /^\d{4}-\d{2}-\d{2}$/.test(b.doneDate || '')) {
        doneAt = new Date(b.doneDate + 'T12:00:00').getTime();
      }
      db.prepare('UPDATE todos SET text = ?, due_date = ?, done_at = ? WHERE id = ?').run(String(b.text || ''), due, doneAt, tid);
      return json(res, 200, { ok: true });
    }
    if (todoMatch && req.method === 'DELETE') {
      const row0 = db.prepare('SELECT * FROM todos WHERE id = ?').get(Number(todoMatch[1]));
      if (!row0) return json(res, 404, { error: '待办不存在' });
      if (!canSeeTask(user, db.prepare('SELECT * FROM tasks WHERE id = ?').get(row0.task_id))) return json(res, 403, { error: '无权操作该任务' });
      db.prepare('DELETE FROM todos WHERE id = ?').run(Number(todoMatch[1]));
      return json(res, 200, { ok: true });
    }
    const toggle = p.match(/^\/api\/todos\/(\d+)\/toggle$/);
    if (toggle && req.method === 'POST') {
      const row0 = db.prepare('SELECT * FROM todos WHERE id = ?').get(Number(toggle[1]));
      if (!row0) return json(res, 404, { error: '待办不存在' });
      if (!canSeeTask(user, db.prepare('SELECT * FROM tasks WHERE id = ?').get(row0.task_id))) return json(res, 403, { error: '无权操作该任务' });
      const b = await readBody(req);
      db.prepare('UPDATE todos SET done = ?, done_at = ? WHERE id = ?')
        .run(b.done ? 1 : 0, b.done ? Date.now() : null, Number(toggle[1]));
      const td = db.prepare('SELECT text FROM todos WHERE id = ?').get(Number(toggle[1]));
      audit(user.username, b.done ? 'todo_done' : 'todo_undone', td ? td.text : '#' + toggle[1]);
      return json(res, 200, { ok: true });
    }

    // ---- 集成设置：webhook / API Token（管理员） ----
    if (p === '/api/settings/integration' && req.method === 'GET') {
      if (superOnly()) return;
      return json(res, 200, { webhookUrl: getSetting('webhook_url') || '', hasApiToken: !!getSetting('api_token') });
    }
    if (p === '/api/settings/integration' && req.method === 'PUT') {
      if (superOnly()) return;
      const b = await readBody(req);
      const url = String(b.webhookUrl || '').trim();
      if (url && !/^https?:\/\//.test(url)) return json(res, 400, { error: 'webhook 地址格式不正确' });
      setSetting('webhook_url', url);
      audit(user.username, 'webhook_update', url ? '已设置' : '已清空');
      return json(res, 200, { ok: true });
    }
    if (p === '/api/settings/api-token' && req.method === 'POST') {
      if (superOnly()) return;
      const token = crypto.randomBytes(24).toString('hex');
      setSetting('api_token', token);
      audit(user.username, 'api_token_generate', '');
      return json(res, 200, { token });
    }
    if (p === '/api/remind/test' && req.method === 'POST') {
      if (superOnly()) return;
      const r = await sendWebhook('个人工作台提醒测试：webhook 配置成功。');
      if (!r.ok) return json(res, 400, { error: '发送失败：' + (r.error || ('HTTP ' + r.status)) });
      audit(user.username, 'reminder_test', '');
      return json(res, 200, { ok: true });
    }
    if (p === '/api/remind/check' && req.method === 'POST') {
      if (superOnly()) return;
      const r = await checkReminders(true);
      return json(res, 200, r);
    }

    // ---- JSON 全量导出/导入（管理员） ----
    if (p === '/api/export.json' && req.method === 'GET') {
      if (superOnly()) return;
      const data = board(user);
      const payload = { version: APP_VERSION, exportedAt: new Date().toISOString(), groups: data.groups, categories: data.categories, tasks: data.tasks };
      const body = JSON.stringify(payload, null, 2);
      audit(user.username, 'export_json', data.tasks.length + ' 条任务');
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        'Content-Disposition': 'attachment; filename="workbench-export.json"',
      });
      return res.end(body);
    }
    if (p === '/api/import.json' && req.method === 'POST') {
      if (superOnly()) return;
      const b = await readBody(req, 10 * 1024 * 1024);
      if (!Array.isArray(b.groups) || !Array.isArray(b.tasks)) return json(res, 400, { error: '导入文件格式不正确' });
      makeBackup('pre-import');
      db.exec('BEGIN');
      try {
        db.exec('DELETE FROM todos; DELETE FROM tasks; DELETE FROM groups; DELETE FROM categories;');
        const insG = db.prepare('INSERT INTO groups (id, label, color, sort) VALUES (?, ?, ?, ?)');
        b.groups.forEach((g, i) => insG.run(g.id, String(g.label || '分组'), /^#[0-9a-fA-F]{6}$/.test(g.color || '') ? g.color : '#6d7cff', i));
        const insC = db.prepare('INSERT INTO categories (id, label, color, sort) VALUES (?, ?, ?, ?)');
        (b.categories || []).forEach((c, i) => insC.run(c.id, String(c.label || '分类'), /^#[0-9a-fA-F]{6}$/.test(c.color || '') ? c.color : '#6d7cff', i));
        const insT = db.prepare('INSERT INTO tasks (id, title, status, group_key, sort, due_date, group_id, category_id, color, manual_order, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        const insTd = db.prepare('INSERT INTO todos (id, task_id, text, done, sort, done_at, due_date) VALUES (?, ?, ?, ?, ?, ?, ?)');
        b.tasks.forEach((t, i) => {
          insT.run(t.id, String(t.title || ''), String(t.status || ''), 'waiting', i,
            /^\d{4}-\d{2}-\d{2}$/.test(t.dueDate || '') ? t.dueDate : null,
            validGroupId(t.groupId), validCategoryId(t.categoryId),
            /^#[0-9a-fA-F]{6}$/.test(t.color || '') ? t.color : '', t.manualOrder ? 1 : 0,
            String(t.owner || '') || user.username);
          (t.todos || []).forEach((td, j) => insTd.run(td.id, t.id, String(td.text || ''), td.done ? 1 : 0, j, td.doneAt || null,
            /^\d{4}-\d{2}-\d{2}$/.test(td.dueDate || '') ? td.dueDate : null));
        });
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        return json(res, 400, { error: '导入失败，数据未改动：' + e.message });
      }
      audit(user.username, 'import_json', b.tasks.length + ' 条任务');
      return json(res, 200, { ok: true, tasks: b.tasks.length });
    }

    // ---- 从备份恢复（管理员；只恢复业务数据，不动用户/会话） ----
    const restoreMatch = p.match(/^\/api\/backups\/([\w.-]+)\/restore$/);
    if (restoreMatch && req.method === 'POST') {
      if (superOnly()) return;
      const file = path.join(BACKUP_DIR, path.basename(restoreMatch[1]));
      if (!fs.existsSync(file)) return json(res, 404, { error: '备份不存在' });
      makeBackup('pre-restore');
      db.exec(`ATTACH DATABASE '${file.replace(/'/g, "''")}' AS bak`);
      try {
        db.exec('BEGIN');
        try {
          for (const table of ['groups', 'categories', 'tasks', 'todos']) {
            const mainCols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
            const bakCols = db.prepare(`PRAGMA bak.table_info(${table})`).all().map(c => c.name);
            const cols = mainCols.filter(c => bakCols.includes(c));
            if (!cols.length) continue;
            db.exec(`DELETE FROM ${table}`);
            db.exec(`INSERT INTO ${table} (${cols.join(',')}) SELECT ${cols.join(',')} FROM bak.${table}`);
          }
          db.exec('COMMIT');
        } catch (e) {
          db.exec('ROLLBACK');
          throw e;
        }
      } finally {
        db.exec('DETACH DATABASE bak');
      }
      audit(user.username, 'restore', path.basename(file));
      return json(res, 200, { ok: true });
    }

    return json(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e);
    return json(res, 500, { error: 'server error' });
  }
});

server.listen(PORT, () => console.log(`workbench listening on :${PORT}, db=${DB_PATH}`));

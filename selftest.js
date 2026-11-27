// 个人工作台自测：node selftest.js（零依赖，起临时实例跑接口检查，不动正式数据）
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PORT = 18099;
const BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wb-selftest-'));
let pass = 0, fail = 0;
function check(name, ok, extra = '') {
  if (ok) { pass++; console.log('  PASS', name); }
  else { fail++; console.log('  FAIL', name, extra); }
}
async function req(method, p, { cookie, body } = {}) {
  const r = await fetch(BASE + p, {
    method,
    headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) { /* csv 等 */ }
  return { status: r.status, json, text, headers: r.headers, setCookie: r.headers.get('set-cookie') };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const srv = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: { ...process.env, PORT: String(PORT), DB_PATH: path.join(tmp, 'test.db'), ADMIN_PASSWORD: 'selftest123', LOGIN_CAPTCHA: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    for (let i = 0; i < 40; i++) {
      try { const r = await req('GET', '/healthz'); if (r.status === 200) break; } catch (e) { /* retry */ }
      await sleep(250);
    }
    console.log('== 基础与安全头');
    const hz = await req('GET', '/healthz');
    check('healthz 200', hz.status === 200 && hz.json.ok);
    check('安全头 X-Content-Type-Options', hz.headers.get('x-content-type-options') === 'nosniff');
    check('安全头 X-Frame-Options', hz.headers.get('x-frame-options') === 'DENY');
    check('安全头 CSP', (hz.headers.get('content-security-policy') || '').includes("default-src 'self'"));

    console.log('== 登录与鉴权');
    check('未登录 board 401', (await req('GET', '/api/board')).status === 401);
    check('错误密码 401', (await req('POST', '/api/login', { body: { username: 'admin', password: 'wrong-pass' } })).status === 401);
    const login = await req('POST', '/api/login', { body: { username: 'admin', password: 'selftest123' } });
    check('正确密码登录', login.status === 200 && login.setCookie);
    const admin = login.setCookie.split(';')[0];

    console.log('== 任务与待办');
    const board0 = await req('GET', '/api/board', { cookie: admin });
    check('种子数据存在', board0.json.tasks.length > 0);
    const t = await req('POST', '/api/tasks', { cookie: admin, body: { title: '自测任务', status: 's', color: '#aabbcc' } });
    check('新建任务', t.status === 200 && t.json.id);
    const td = await req('POST', `/api/tasks/${t.json.id}/todos`, { cookie: admin, body: { text: '自测待办' } });
    check('新建待办', td.status === 200 && td.json.id);
    check('勾选待办', (await req('POST', `/api/todos/${td.json.id}/toggle`, { cookie: admin, body: { done: true } })).status === 200);
    const board1 = await req('GET', '/api/board', { cookie: admin });
    const mine = board1.json.tasks.find(x => x.id === t.json.id);
    check('看板含新任务且颜色保留', mine && mine.color === '#aabbcc' && mine.todos[0].done === true);

    console.log('== 角色权限（普通用户/管理/超级管理员）');
    check('短密码建用户被拒（<8位）', (await req('POST', '/api/users', { cookie: admin, body: { username: 'm1', password: 'short1', role: 'user' } })).status === 400);
    check('建普通用户', (await req('POST', '/api/users', { cookie: admin, body: { username: 'm1', password: 'member123', role: 'user' } })).status === 200);
    check('建管理', (await req('POST', '/api/users', { cookie: admin, body: { username: 'mgr', password: 'manager123', role: 'manager' } })).status === 200);
    const mLogin = await req('POST', '/api/login', { body: { username: 'm1', password: 'member123' } });
    const member = mLogin.setCookie.split(';')[0];
    const gLogin = await req('POST', '/api/login', { body: { username: 'mgr', password: 'manager123' } });
    const mgr = gLogin.setCookie.split(';')[0];
    const mBoard = await req('GET', '/api/board', { cookie: member });
    check('普通用户看不到他人的任务', mBoard.status === 200 && !mBoard.json.tasks.some(x => x.id === t.json.id));
    const gBoard = await req('GET', '/api/board', { cookie: mgr });
    check('管理看不到超级管理员的任务', gBoard.status === 200 && !gBoard.json.tasks.some(x => x.id === t.json.id));
    check('普通用户删他人任务 403', (await req('DELETE', `/api/tasks/${t.json.id}`, { cookie: member })).status === 403);
    check('普通用户导出 CSV（仅自己范围）', (await req('GET', '/api/export.csv', { cookie: member })).status === 200);
    check('普通用户用户管理 403', (await req('GET', '/api/users', { cookie: member })).status === 403);
    check('普通用户外观设置 403', (await req('PUT', '/api/settings/appearance', { cookie: member, body: { siteName: 'x', theme: 'dark' } })).status === 403);
    const mt = await req('POST', '/api/tasks', { cookie: member, body: { title: '普通用户的任务', status: '', groupId: 1 } });
    check('普通用户建自己的任务', mt.status === 200);
    const gBoard2 = await req('GET', '/api/board', { cookie: mgr });
    check('管理能看到普通用户的任务', gBoard2.json.tasks.some(x => x.id === mt.json.id));
    check('管理能删普通用户的任务', (await req('DELETE', `/api/tasks/${mt.json.id}`, { cookie: mgr })).status === 200);
    const gt = await req('POST', '/api/tasks', { cookie: mgr, body: { title: '管理的任务', status: '', groupId: 1 } });
    const mBoard2 = await req('GET', '/api/board', { cookie: member });
    check('普通用户看不到管理的任务', !mBoard2.json.tasks.some(x => x.id === gt.json.id));
    const aBoard = await req('GET', '/api/board', { cookie: admin });
    check('超级管理员能看到所有人的任务', aBoard.json.tasks.some(x => x.id === gt.json.id) && aBoard.json.tasks.some(x => x.id === t.json.id));

    console.log('== 导出/导入往返');
    const exp = await req('GET', '/api/export.json', { cookie: admin });
    check('导出 JSON', exp.status === 200 && Array.isArray(exp.json.tasks));
    const imp = await req('POST', '/api/import.json', { cookie: admin, body: exp.json });
    check('导入 JSON', imp.status === 200);
    const board2 = await req('GET', '/api/board', { cookie: admin });
    const mine2 = board2.json.tasks.find(x => x.id === t.json.id);
    check('导入后颜色不丢', mine2 && mine2.color === '#aabbcc');
    const bad = JSON.parse(JSON.stringify(exp.json));
    bad.tasks.push({ ...bad.tasks[0] });
    const badImp = await req('POST', '/api/import.json', { cookie: admin, body: bad });
    check('坏导入被拒', badImp.status === 400);
    const board3 = await req('GET', '/api/board', { cookie: admin });
    check('坏导入后数据完好', board3.json.tasks.length === board2.json.tasks.length);

    console.log('== 登录锁定');
    let last = 0;
    for (let i = 0; i < 5; i++) last = (await req('POST', '/api/login', { body: { username: 'm1', password: 'wrong-pass' } })).status;
    check('连错5次锁定 429', last === 429);
    const spoof = await fetch(BASE + '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '9.9.9.9' },
      body: JSON.stringify({ username: 'm1', password: 'wrong-pass' }),
    });
    check('伪造 XFF 不能绕过锁定', spoof.status === 429);
  } finally {
    srv.kill();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log(`\n结果: ${pass} 通过, ${fail} 失败`);
  process.exit(fail ? 1 : 0);
})();

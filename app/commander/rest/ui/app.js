// Xray dashboard: a single file, no build step, no dependencies.
//
// The page talks to the HTTP API it is served from. It never writes HTML from
// strings: every node is created with createElement and filled with textContent,
// so the Content-Security-Policy can forbid inline script and require Trusted
// Types without exceptions.
'use strict';

// ---------------------------------------------------------------- preferences

const prefs = {
  get(key) {
    try { return localStorage.getItem('xray.' + key); } catch { return null; }
  },
  set(key, value) {
    try {
      if (value == null || value === '') localStorage.removeItem('xray.' + key);
      else localStorage.setItem('xray.' + key, value);
    } catch { /* storage blocked: the preference lasts for this page only */ }
  },
};

// ---------------------------------------------------------------- language

// English strings are the keys; ZH translates them. {0}, {1}… are arguments.
const ZH = {
  'Overview': '概览', 'Connections': '连接', 'Outbounds': '出站', 'Routing': '路由', 'Inbounds': '入站', 'Logs': '日志',
  'Sections': '页面', 'Settings': '设置', 'Appearance': '外观', 'Language': '语言',
  'System ({0})': '跟随系统（{0}）', 'light': '浅色', 'dark': '深色', 'Light': '浅色', 'Dark': '深色',
  'Forget the secret': '退出（忘记密钥）', 'Live': '实时', 'Disconnected': '已断开', 'Connecting…': '连接中…',
  'Sign in': '登录', 'Secret': '密钥', 'This instance asks for the secret set in "api.secret".': '该实例设置了 "api.secret"，请输入密钥。',
  'The secret is wrong or missing.': '密钥错误或未填写。', 'Cannot reach Xray: {0}': '连不上 Xray：{0}',
  'Cannot reach Xray': '连不上 Xray', 'Try again': '重试',
  'Upload': '上传', 'Download': '下载', 'Uploaded': '已上传', 'Downloaded': '已下载',
  'Memory in use': '内存占用', 'Goroutines': '协程数', 'Traffic': '流量', 'Table': '表格',
  'Traffic, last two minutes': '近两分钟流量', 'Time': '时间',
  'Upload and download speed over the last two minutes': '近两分钟的上传与下载速度',
  'Traffic by outbound': '按出站的流量', 'Outbound': '出站', 'Inbound': '入站',
  '↑ Speed': '↑ 速度', '↓ Speed': '↓ 速度', '↑ Total': '↑ 总量', '↓ Total': '↓ 总量',
  'No connections.': '没有连接。', 'Instance': '实例', 'Version': '版本', 'Platform': '平台', 'Started': '启动于', 'Uptime': '运行时长',
  'Filter: host, user, rule, outbound…': '筛选：域名、用户、规则、出站…', 'Filter connections': '筛选连接',
  'Pause': '暂停', 'Close shown': '关闭所列连接', 'Host': '目标', 'Network': '网络', 'Source': '来源', 'Route': '路由',
  'Age': '时长', 'Actions': '操作', 'Close': '关闭', 'Close connection to {0}': '关闭到 {0} 的连接',
  'default route': '默认出站', 'Close {0} connections?': '关闭 {0} 条连接？',
  'The connections matching “{0}” are closed.': '匹配 “{0}” 的连接会被断开。',
  'Every connection is closed.': '所有连接都会被断开。', 'Closed {0} connections.': '已关闭 {0} 条连接。',
  'Total ↑ {0} ↓ {1}': '合计 ↑ {0} ↓ {1}',
  'Test all': '全部测速', 'Add': '新增', 'Tag': '标签', 'Protocol': '协议', 'Health': '健康', 'Last test': '测速',
  'default': '默认', 'Test': '测速', 'Details': '详情', 'Delete': '删除', 'Testing…': '测速中…', 'Failed': '失败',
  'Down': '不可用', 'No observatory': '未配置 observatory', 'Testing {0}/{1}': '测速 {0}/{1}',
  'Delete outbound {0}?': '删除出站 {0}？', 'Delete inbound {0}?': '删除入站 {0}？',
  'It is removed from the running instance; the configuration file is not changed.': '只从运行中的实例里删除，配置文件不变。',
  'Deleted {0}.': '已删除 {0}。', 'Added {0}.': '已新增 {0}。',
  'Add outbound': '新增出站', 'Add inbound': '新增入站', 'Add rules': '新增规则', 'Add user': '新增用户',
  'Written as in config.json: one object, a list, or {"outbounds": [...]}.': '与 config.json 写法相同：一个对象、一个数组，或 {"outbounds": [...]}。',
  'Written as in config.json: one object, a list, or {"inbounds": [...]}.': '与 config.json 写法相同：一个对象、一个数组，或 {"inbounds": [...]}。',
  'Rules as written in "routing": one rule, a list, or {"rules": [...], "balancers": [...]}. They are appended.': '与 "routing" 里的写法相同：一条规则、一个数组，或 {"rules": [...], "balancers": [...]}。追加到末尾。',
  'One entry of "clients" as written in config.json, or a list of them. Each needs an email.': '与 config.json 里 "clients" 的一项写法相同，也可以是数组。每个用户都要有 email。',
  'Not valid JSON: {0}': 'JSON 格式错误：{0}', 'Cancel': '取消', 'Save': '保存',
  'Where does it go?': '这个目标走哪？', 'Target': '目标', 'Any inbound': '任意入站', 'Check': '查询',
  'Rule': '规则', 'Balancer': '负载均衡', 'Note': '提示', 'No rule matched: the default outbound.': '没有规则命中：走默认出站。',
  'DNS lookup': 'DNS 查询', 'Name': '域名', 'Type': '类型', 'Look up': '查询', 'Addresses': '地址', 'TTL': 'TTL',
  'Static hosts': '静态 hosts', 'DNS rules': 'DNS 规则', 'Servers, in order': '服务器顺序', 'Error': '错误', 'none': '无',
  'Balancers': '负载均衡器', 'No balancers.': '没有负载均衡器。', 'Strategy': '策略', 'Selectors': '选择器',
  'Fallback': '回落', 'Pinned to {0}': '已钉住 {0}', 'Pin': '钉住', 'Unpin': '取消钉住', 'Pin {0}': '钉住 {0}',
  'Unpin {0}': '取消钉住 {0}', 'preferred': '策略首选', 'Test members': '测速成员',
  'Rules': '规则', 'Match': '条件', 'To': '去往', 'No rules.': '没有规则。', 'Delete rule {0}?': '删除规则 {0}？',
  'Listen': '监听', 'Port': '端口', 'Users': '用户', 'Users of {0}': '{0} 的用户', 'No users.': '没有用户。',
  'Email': 'Email', 'Level': '等级', 'Online IPs': '在线 IP', 'Disconnect': '断开', 'Remove': '移除',
  'Remove user {0}?': '移除用户 {0}？', 'The user is removed and its connections are closed.': '用户会被移除，其连接立即断开。',
  'Removed {0}.': '已移除 {0}。', 'Hide': '收起',
  'Level filter': '级别', 'Filter lines': '筛选日志', 'Follow': '跟随最新', 'Clear': '清空', 'Resume': '继续', 'Log lines': '日志',
  'Lines below the configured "loglevel" are never produced.': '低于配置中 "loglevel" 的日志不会产生。',
  'Nothing here.': '没有内容。', 'Sortable': '可排序', 'Sorted by {0}, {1}.': '已按{0}{1}排序。',
  'ascending': '升序', 'descending': '降序', 'Updated.': '已更新。', 'Pinned {0} to {1}.': '{0} 已钉住 {1}。', 'Unpinned {0}.': '{0} 已取消钉住。',
};

let lang = prefs.get('lang') || ((navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en');

function t(text, ...args) {
  let out = (lang === 'zh' && ZH[text]) || text;
  args.forEach((arg, i) => { out = out.replaceAll(`{${i}}`, String(arg)); });
  return out;
}

// ---------------------------------------------------------------- DOM helpers

function flat(children) {
  return children.flat(Infinity).filter((c) => c != null && c !== false && c !== '');
}

function setProps(el, props) {
  if (!props) return;
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
    else if (key === 'value' || key === 'checked') el[key] = value;
    else el.setAttribute(key, value === true ? '' : String(value));
  }
}

// h creates an HTML element: h('a', {href: '#'}, 'text', child, [more]).
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  setProps(el, props);
  el.append(...flat(children));
  return el;
}

const SVG = 'http://www.w3.org/2000/svg';
function s(tag, props, ...children) {
  const el = document.createElementNS(SVG, tag);
  setProps(el, props);
  el.append(...flat(children));
  return el;
}

let uidSeq = 0;
const uid = (prefix) => `${prefix}-${++uidSeq}`;

const hidden = (text) => h('span', { class: 'visually-hidden' }, text);

// button makes a button; of names the thing it acts on, for screen readers to
// tell a row's "Delete" from the next row's.
function button(label, onclick, { kind = '', small = true, aria, title, of } = {}) {
  return h('button', {
    type: 'button',
    class: ['btn', small && 'small', kind].filter(Boolean).join(' '),
    'aria-label': aria || (of ? `${label} ${of}` : null),
    title,
    onclick,
  }, label);
}

const HAS_INVOKERS = 'commandForElement' in HTMLButtonElement.prototype;
const HAS_CLOSEDBY = 'closedBy' in HTMLDialogElement.prototype;

// ---------------------------------------------------------------- formatting

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
function fmtBytes(n) {
  if (!Number.isFinite(n)) return '—';
  let v = Math.abs(n);
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) { v /= 1024; i++; }
  const digits = i === 0 ? 0 : v < 10 ? 2 : v < 100 ? 1 : 0;
  return `${n < 0 ? '-' : ''}${+v.toFixed(digits)} ${UNITS[i]}`;
}
const fmtSpeed = (n) => fmtBytes(n) + '/s';
function fmtDuration(seconds) {
  const sec = Math.max(0, Math.floor(seconds));
  const d = Math.floor(sec / 86400);
  const hh = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${hh}h`;
  if (hh) return `${hh}h ${m}m`;
  if (m) return `${m}m ${sec % 60}s`;
  return `${sec}s`;
}
// Dates and numbers follow the language of the dashboard.
let formats;
function setFormats() {
  const locale = lang === 'zh' ? 'zh-CN' : 'en';
  formats = {
    time: new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }),
    dateTime: new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'medium' }),
    num: new Intl.NumberFormat(locale),
  };
}
setFormats();
const fmtTime = (d) => formats.time.format(d);
const fmtDateTime = (d) => formats.dateTime.format(d);
const fmtNum = (n) => formats.num.format(n);
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function delayClass(ms) {
  return ms < 300 ? 'good' : ms < 800 ? 'warning' : 'serious';
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}
function randomUUID() {
  if (crypto.randomUUID) return crypto.randomUUID(); // secure contexts only
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function randomSecret(n = 16) {
  return btoa(String.fromCharCode(...randomBytes(n)));
}

// ---------------------------------------------------------------- API

// The API sits at the root the dashboard is served under: "" normally, or a
// prefix when a reverse proxy mounts everything at /something/ui/.
const BASE = location.pathname.replace(/\/ui(\/.*)?$/, '');

const auth = {
  get secret() { return prefs.get('secret') || ''; },
  set secret(v) { prefs.set('secret', v); },
};

class ApiError extends Error {
  constructor(status, code, message, body) {
    super(message);
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

async function api(method, path, body) {
  const headers = {};
  if (auth.secret) headers.Authorization = 'Bearer ' + auth.secret;
  const init = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(BASE + path, init);
  } catch (e) {
    throw new ApiError(0, 'network', t('Cannot reach Xray: {0}', e.message));
  }
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = text; }
  }
  if (res.status === 401) {
    app.unauthorized();
    throw new ApiError(401, 'unauthorized', t('The secret is wrong or missing.'), data);
  }
  if (!res.ok) {
    const message = (data && typeof data === 'object' && data.error) || `${res.status} ${res.statusText}`;
    throw new ApiError(res.status, data?.code ?? '', message, data);
  }
  return data;
}
const get = (path) => api('GET', path);
const seg = encodeURIComponent;

function query(path, params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v != null && v !== '') q.set(k, v);
  const qs = q.toString();
  return qs ? `${path}?${qs}` : path;
}

// Live is one WebSocket stream of JSON messages that reconnects by itself.
class Live {
  constructor(path, onData, onState) {
    this.path = path;
    this.onData = onData;
    this.onState = onState;
    this.ws = null;
    this.retry = 0;
    this.stopped = true;
  }

  start() {
    if (!this.stopped) return this;
    this.stopped = false;
    this.open();
    return this;
  }

  open() {
    clearTimeout(this.timer);
    const url = new URL(BASE + this.path, location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    if (auth.secret) url.searchParams.set('token', auth.secret);
    const ws = new WebSocket(url);
    this.ws = ws;
    this.onState?.('connecting');
    ws.onopen = () => {
      this.retry = 0;
      this.onState?.('on');
    };
    ws.onmessage = (e) => {
      let v;
      try { v = JSON.parse(e.data); } catch { return; }
      this.onData(v);
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      if (this.stopped) return;
      this.onState?.('down');
      const wait = Math.min(10000, 500 * 2 ** this.retry++);
      this.timer = setTimeout(() => this.open(), wait);
      // A WebSocket hides the status of a refused handshake: ask plainly, so
      // that a wrong secret brings the sign-in back.
      if (this.retry === 1) get('/version').catch(() => {});
    };
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    const ws = this.ws;
    this.ws = null;
    ws?.close();
  }
}

// Scope owns what a page starts, so that leaving the page stops all of it.
class Scope {
  constructor() {
    this.cleanups = [];
    this.lives = [];
    this.resumers = [];
  }

  add(fn) { this.cleanups.push(fn); }

  live(path, onData) {
    const l = new Live(path, onData);
    this.lives.push(l);
    if (!document.hidden) l.start();
    return l;
  }

  drop(live) {
    live.stop();
    this.lives = this.lives.filter((l) => l !== live);
  }

  // every runs fn on an interval while the page is visible.
  every(ms, fn) {
    const id = setInterval(() => { if (!document.hidden) fn(); }, ms);
    this.add(() => clearInterval(id));
  }

  onResume(fn) { this.resumers.push(fn); }

  pause() { for (const l of this.lives) l.stop(); }

  resume() {
    for (const l of this.lives) l.start();
    for (const fn of this.resumers) fn();
  }

  dispose() {
    this.pause();
    for (const fn of this.cleanups) fn();
    this.cleanups = [];
    this.lives = [];
    this.resumers = [];
  }
}

// ---------------------------------------------------------------- traffic

// The traffic stream runs for as long as the dashboard is open, even in a
// hidden tab, so that the chart has its history when the page comes back.
const traffic = {
  samples: [],
  latest: null,
  subs: new Set(),
  push(v) {
    const sample = { t: Date.now(), ...v };
    this.samples.push(sample);
    if (this.samples.length > 600) this.samples.shift();
    this.latest = sample;
    for (const fn of this.subs) fn(sample);
  },
  window(ms) {
    const from = Date.now() - ms - 1500;
    return this.samples.filter((x) => x.t >= from);
  },
};

// SpeedTracker turns the byte counts of successive connection snapshots into
// per-connection speeds.
class SpeedTracker {
  constructor() {
    this.prev = new Map();
    this.at = 0;
  }

  update(connections) {
    const now = performance.now();
    const dt = this.at ? (now - this.at) / 1000 : 0;
    this.at = now;
    const next = new Map();
    const out = connections.map((c) => {
      const p = this.prev.get(c.id);
      next.set(c.id, c);
      return {
        ...c,
        upSpeed: p && dt > 0 ? Math.max(0, (c.upload - p.upload) / dt) : 0,
        downSpeed: p && dt > 0 ? Math.max(0, (c.download - p.download) / dt) : 0,
      };
    });
    this.prev = next;
    return out;
  }
}

// ---------------------------------------------------------------- UI pieces

let toastBox = null;
function toast(message, kind = 'ok') {
  if (!toastBox) return;
  const el = h('div', { class: kind === 'error' ? 'toast error' : 'toast' }, message);
  toastBox.append(el);
  // Showing it again puts it above a modal dialog opened since.
  try {
    if (toastBox.matches(':popover-open')) toastBox.hidePopover();
    toastBox.showPopover();
  } catch { /* no popover support: it is still in the page */ }
  setTimeout(() => {
    el.remove();
    if (!toastBox.childElementCount) {
      try { toastBox.hidePopover(); } catch { /* already hidden */ }
    }
  }, kind === 'error' ? 8000 : 3500);
}
const fail = (e) => { if (e?.status !== 401) toast(e.message, 'error'); };

// openDialog shows a modal dialog. With onSubmit it is a form: the dialog stays
// open, showing the error, until onSubmit resolves. It resolves to whether the
// form was submitted.
function openDialog({ title, body, submit, danger = false, onSubmit, lightDismiss = true }) {
  const id = uid('dlg');
  const err = h('p', { class: 'error-text', role: 'alert', hidden: true });
  const closeAttrs = { type: 'button', commandfor: id, command: 'close' };
  const submitBtn = onSubmit
    ? h('button', { type: 'submit', class: danger ? 'btn destructive' : 'btn primary' }, submit || t('Save'))
    : null;
  const form = h('form', {},
    h('div', { class: 'dlg-head' },
      h('h2', { id: id + '-title' }, title),
      h('button', { ...closeAttrs, class: 'btn small', 'aria-label': t('Close') }, '✕')),
    h('div', { class: 'dlg-body' }, body, err),
    h('div', { class: 'dlg-foot' },
      h('button', { ...closeAttrs, class: 'btn' }, onSubmit ? t('Cancel') : t('Close')),
      submitBtn));
  // Light dismiss for views; forms close only on Esc or a button, so that a
  // stray click does not lose what was typed.
  const dlg = h('dialog', { id, 'aria-labelledby': id + '-title', closedby: lightDismiss ? 'any' : 'closerequest' }, form);

  if (!HAS_INVOKERS) {
    for (const b of dlg.querySelectorAll('[command="close"]')) b.addEventListener('click', () => dlg.close());
  }
  if (lightDismiss && !HAS_CLOSEDBY) {
    dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  }
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!onSubmit) { dlg.close(); return; }
    submitBtn.disabled = true;
    err.hidden = true;
    try {
      await onSubmit(form);
      dlg.close('ok');
    } catch (x) {
      err.textContent = x.message;
      err.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });

  const done = new Promise((resolve) => {
    dlg.addEventListener('close', () => {
      resolve(dlg.returnValue === 'ok');
      dlg.remove();
    });
  });
  document.body.append(dlg);
  dlg.showModal();
  return done;
}

function ask({ title, text, confirm }) {
  return openDialog({
    title,
    body: text && h('p', { class: 'hint' }, text),
    submit: confirm,
    danger: true,
    onSubmit: async () => {},
  });
}

function showJSON(title, data) {
  return openDialog({ title, body: h('pre', { class: 'json', tabindex: '0' }, JSON.stringify(data, null, 2)) });
}

function jsonDialog({ title, hint, template, submit, send }) {
  const area = h('textarea', {
    name: 'json', required: true, spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off',
    'aria-label': title, value: JSON.stringify(template, null, 2),
  });
  return openDialog({
    title,
    lightDismiss: false,
    body: [h('p', { class: 'hint' }, hint), area],
    submit: submit || t('Add'),
    onSubmit: async () => {
      let body;
      try { body = JSON.parse(area.value); } catch (e) { throw new Error(t('Not valid JSON: {0}', e.message)); }
      await send(body);
    },
  });
}

async function pool(items, n, fn) {
  let next = 0;
  const worker = async () => {
    while (next < items.length) await fn(items[next++]);
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
}

function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function statusText(kind, text, title) {
  return h('span', { class: `status ${kind}`, title }, text);
}

// Table is a sortable table that is updated in place: rows are matched by key,
// their cells rewritten only when the text changes and reordered by moving
// them, so that focus, hover and selection survive a live update.
//
// A column is {id, label, render(row) → text or nodes, sub?(row) → text,
// title?(row), sort?(row) → number or text, align: 'r', static: true (render
// once, for buttons), class}.
class Table {
  constructor({ name, caption, columns, key, sort, empty }) {
    this.name = name;
    this.columns = columns;
    this.key = key;
    this.rows = [];
    this.current = new Map();
    this.trs = new Map();
    this.sort = sort || null;
    const saved = name && prefs.get('sort.' + name);
    if (saved) {
      const [col, dir] = saved.split(':');
      if (columns.some((c) => c.id === col && c.sort)) this.sort = { col, dir };
    }

    const captionId = uid('cap');
    const head = h('tr');
    for (const c of columns) {
      const th = h('th', { scope: 'col', class: c.align === 'r' ? 'r' : null });
      if (c.sort) {
        th.append(h('button', { type: 'button', 'aria-description': t('Sortable'), onclick: () => this.toggle(c) }, c.label));
      } else {
        th.append(c.id === 'actions' ? hidden(c.label) : c.label);
      }
      c.th = th;
      head.append(th);
    }
    this.tbody = h('tbody');
    this.wrap = h('div', { class: 'table-wrap', role: 'region', tabindex: '0', 'aria-labelledby': captionId },
      h('table', {}, h('caption', { id: captionId, class: 'visually-hidden' }, caption), h('thead', {}, head), this.tbody));
    this.emptyEl = h('p', { class: 'empty' }, empty || t('Nothing here.'));
    this.announce = h('div', { class: 'visually-hidden', role: 'status' });
    this.el = h('div', {}, this.wrap, this.emptyEl, this.announce);
    this.paintHeaders();
  }

  toggle(c) {
    const dir = this.sort?.col === c.id && this.sort.dir === 'ascending' ? 'descending' : 'ascending';
    this.sort = { col: c.id, dir };
    if (this.name) prefs.set('sort.' + this.name, `${c.id}:${dir}`);
    this.paintHeaders();
    this.update(this.rows);
    this.announce.textContent = t('Sorted by {0}, {1}.', c.label, t(dir));
  }

  paintHeaders() {
    for (const c of this.columns) {
      if (this.sort?.col === c.id) c.th.setAttribute('aria-sort', this.sort.dir);
      else c.th.removeAttribute('aria-sort');
    }
  }

  sorted(rows) {
    const c = this.sort && this.columns.find((x) => x.id === this.sort.col);
    if (!c?.sort) return rows;
    const factor = this.sort.dir === 'ascending' ? 1 : -1;
    const keyed = rows.map((row) => ({ row, v: c.sort(row) }));
    keyed.sort((a, b) => {
      const x = a.v;
      const y = b.v;
      if (typeof x === 'number' && typeof y === 'number') return factor * (x - y);
      return factor * collator.compare(String(x ?? ''), String(y ?? ''));
    });
    return keyed.map((k) => k.row);
  }

  create(row, k) {
    const tr = h('tr');
    tr.parts = [];
    for (const c of this.columns) {
      const cls = [c.align === 'r' && 'r num', c.class].filter(Boolean).join(' ');
      const td = h('td', { class: cls || null });
      let part = null;
      if (c.static) {
        td.append(...flat([c.render(row, () => this.current.get(k))]));
      } else if (c.sub) {
        part = { main: h('span', {}), sub: h('span', { class: 'sub' }) };
        td.append(part.main, part.sub);
      }
      tr.parts.push({ td, part });
      tr.append(td);
    }
    return tr;
  }

  fill(tr, row) {
    this.columns.forEach((c, i) => {
      if (c.static) return;
      const { td, part } = tr.parts[i];
      const v = c.render(row);
      const target = part ? part.main : td;
      if (typeof v === 'string' || typeof v === 'number') {
        const text = String(v);
        if (target.firstElementChild || target.textContent !== text) target.textContent = text;
      } else {
        target.replaceChildren(...flat([v]));
      }
      if (part) {
        const sub = c.sub(row) || '';
        if (part.sub.textContent !== sub) part.sub.textContent = sub;
        part.sub.hidden = !sub;
      }
      if (c.title) {
        const title = c.title(row) || '';
        if (td.title !== title) td.title = title;
      }
    });
  }

  update(rows) {
    this.rows = rows;
    const sorted = this.sorted(rows);
    const seen = new Set();
    this.current = new Map();
    for (const row of sorted) {
      const k = this.key(row);
      seen.add(k);
      this.current.set(k, row);
      let tr = this.trs.get(k);
      if (!tr) {
        tr = this.create(row, k);
        this.trs.set(k, tr);
      }
      this.fill(tr, row);
    }
    for (const [k, tr] of this.trs) {
      if (!seen.has(k)) {
        tr.remove();
        this.trs.delete(k);
      }
    }
    let at = this.tbody.firstElementChild;
    for (const row of sorted) {
      const tr = this.trs.get(this.key(row));
      if (tr === at) {
        at = at.nextElementSibling;
        continue;
      }
      // moveBefore keeps focus and state in a row that moves.
      if (tr.parentNode === this.tbody && this.tbody.moveBefore) {
        try { this.tbody.moveBefore(tr, at); continue; } catch { /* fall back */ }
      }
      this.tbody.insertBefore(tr, at);
    }
    this.emptyEl.hidden = rows.length > 0;
  }
}

// ---------------------------------------------------------------- chart

// niceTicks returns 3-6 round steps in the binary unit that fits max.
function niceTicks(max) {
  let unit = 1;
  while (max / unit >= 1024) unit *= 1024;
  const raw = max / unit / 4;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const n = raw / mag;
  const step = (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * mag * unit;
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(v);
  return { ticks, top };
}

class TrafficChart {
  constructor(spanMs) {
    this.span = spanMs;
    this.samples = [];
    this.width = 0;
    this.height = 240;
    this.pointerX = null; // set while a pointer hovers
    this.focusT = null; // set while the keyboard explores
    this.svg = s('svg', { role: 'img', tabindex: '0', 'aria-label': t('Upload and download speed over the last two minutes') });
    this.cross = s('line', { class: 'crosshair', visibility: 'hidden' });
    this.dotUp = s('circle', { class: 'dot up', r: 4, visibility: 'hidden' });
    this.dotDown = s('circle', { class: 'dot down', r: 4, visibility: 'hidden' });
    this.tip = h('div', { class: 'tooltip', hidden: true, 'aria-hidden': 'true' });
    this.el = h('div', { class: 'chart' }, this.svg, this.tip);

    this.ro = new ResizeObserver(([entry]) => {
      const w = Math.round(entry.contentRect.width);
      if (w !== this.width) {
        this.width = w;
        this.render();
      }
    });
    this.ro.observe(this.el);
    this.svg.addEventListener('pointermove', (e) => {
      this.pointerX = e.clientX - this.svg.getBoundingClientRect().left;
      this.focusT = null;
      this.paintHover();
    });
    this.svg.addEventListener('pointerleave', () => {
      this.pointerX = null;
      this.paintHover();
    });
    this.svg.addEventListener('focus', () => {
      if (this.pointerX == null && this.samples.length) this.focusT = this.samples.at(-1).t;
      this.paintHover();
    });
    this.svg.addEventListener('blur', () => {
      this.focusT = null;
      this.paintHover();
    });
    this.svg.addEventListener('keydown', (e) => this.key(e));
  }

  destroy() { this.ro.disconnect(); }

  key(e) {
    const S = this.samples;
    if (!S.length) return;
    let i = S.findIndex((x) => x.t === this.focusT);
    if (i < 0) i = S.length - 1;
    if (e.key === 'ArrowLeft') i = Math.max(0, i - 1);
    else if (e.key === 'ArrowRight') i = Math.min(S.length - 1, i + 1);
    else if (e.key === 'Home') i = 0;
    else if (e.key === 'End') i = S.length - 1;
    else if (e.key === 'Escape') { this.focusT = null; this.paintHover(); return; }
    else return;
    e.preventDefault();
    this.pointerX = null;
    this.focusT = S[i].t;
    this.paintHover();
  }

  draw(samples) {
    this.samples = samples;
    this.render();
  }

  render() {
    const W = this.width;
    const H = this.height;
    if (!W) return;
    const m = { l: 62, r: 76, t: 10, b: 24 };
    const pw = Math.max(10, W - m.l - m.r);
    const ph = H - m.t - m.b;
    const S = this.samples;
    const now = S.length ? S.at(-1).t : Date.now();
    const t0 = now - this.span;
    const max = Math.max(1024, ...S.map((x) => Math.max(x.up, x.down)));
    const { ticks, top } = niceTicks(max);
    const x = (tt) => m.l + ((tt - t0) / this.span) * pw;
    const y = (v) => m.t + ph - (v / top) * ph;
    this.geo = { m, pw, ph, x, y, W, H };

    const nodes = [];
    for (const v of ticks) {
      nodes.push(s('line', { class: v === 0 ? 'baseline' : 'gridline', x1: m.l, x2: m.l + pw, y1: y(v), y2: y(v) }));
      nodes.push(s('text', { class: 'tick', x: m.l - 8, y: y(v), 'text-anchor': 'end', 'dominant-baseline': 'middle' }, fmtSpeed(v)));
    }
    const step = pw < 420 ? 60000 : 30000;
    for (let tt = Math.ceil(t0 / step) * step; tt <= now; tt += step) {
      nodes.push(s('text', { class: 'tick', x: x(tt), y: H - 4, 'text-anchor': 'middle' }, fmtTime(tt)));
    }
    const visible = S.filter((p) => p.t >= t0);
    // A gap in the samples (the stream was down) breaks the line rather than
    // drawing a slope across time nobody measured.
    const path = (key) => visible.map((p, i) => {
      const jump = i === 0 || p.t - visible[i - 1].t > 3000;
      return `${jump ? 'M' : 'L'}${x(p.t).toFixed(1)},${y(p[key]).toFixed(1)}`;
    }).join('');
    if (visible.length > 1) {
      nodes.push(s('path', { class: 'line up', d: path('up') }));
      nodes.push(s('path', { class: 'line down', d: path('down') }));
      // Direct labels at the line ends, pushed apart when they would collide.
      const last = visible.at(-1);
      let yu = y(last.up);
      let yd = y(last.down);
      if (Math.abs(yu - yd) < 14) {
        const mid = (yu + yd) / 2;
        const upAbove = last.up >= last.down;
        yu = mid + (upAbove ? -7 : 7);
        yd = mid + (upAbove ? 7 : -7);
      }
      const lx = x(last.t) + 8;
      nodes.push(s('text', { class: 'end-label', x: lx, y: yu, 'dominant-baseline': 'middle' }, t('Upload')));
      nodes.push(s('text', { class: 'end-label', x: lx, y: yd, 'dominant-baseline': 'middle' }, t('Download')));
    }
    this.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    this.svg.replaceChildren(...nodes, this.cross, this.dotUp, this.dotDown);
    this.paintHover();
  }

  paintHover() {
    const S = this.samples;
    const g = this.geo;
    let sample = null;
    if (g && S.length) {
      if (this.pointerX != null) {
        let best = Infinity;
        for (const p of S) {
          const d = Math.abs(g.x(p.t) - this.pointerX);
          if (d < best) { best = d; sample = p; }
        }
      } else if (this.focusT != null) {
        sample = S.find((p) => p.t === this.focusT) || null;
      }
    }
    const show = sample && g.x(sample.t) >= g.m.l - 1;
    for (const el of [this.cross, this.dotUp, this.dotDown]) el.setAttribute('visibility', show ? 'visible' : 'hidden');
    this.tip.hidden = !show;
    if (!show) return;
    const cx = g.x(sample.t);
    setProps(this.cross, { x1: cx, x2: cx, y1: g.m.t, y2: g.m.t + g.ph });
    setProps(this.dotUp, { cx, cy: g.y(sample.up) });
    setProps(this.dotDown, { cx, cy: g.y(sample.down) });
    this.tip.replaceChildren(
      h('div', { class: 't' }, fmtTime(sample.t)),
      h('div', { class: 'v' }, h('span', { class: 'key up' }), t('Upload'), h('strong', {}, fmtSpeed(sample.up))),
      h('div', { class: 'v' }, h('span', { class: 'key down' }), t('Download'), h('strong', {}, fmtSpeed(sample.down))));
    const tw = this.tip.offsetWidth;
    let left = cx + 14;
    if (left + tw > g.W) left = cx - 14 - tw;
    this.tip.style.translate = `${Math.max(0, left)}px ${g.m.t}px`;
  }
}

// ---------------------------------------------------------------- pages

function pageHead(title, ...extra) {
  return h('div', { class: 'page-head' }, h('h1', {}, title), extra);
}

function card(title, ...children) {
  const id = uid('card');
  return h('section', { class: 'card', 'aria-labelledby': id }, h('h2', { id }, title), children);
}

// ---- overview

function Overview(main, scope) {
  const tile = (label, key) => {
    const dd = h('dd', {}, '—');
    return {
      el: h('div', { class: 'tile' }, h('dt', {}, key && h('span', { class: `key ${key}`, 'aria-hidden': 'true' }), label), dd),
      set: (v) => { if (dd.textContent !== v) dd.textContent = v; },
    };
  };
  const tiles = {
    up: tile(t('Upload'), 'up'),
    down: tile(t('Download'), 'down'),
    upTotal: tile(t('Uploaded')),
    downTotal: tile(t('Downloaded')),
    conns: tile(t('Connections')),
    mem: tile(t('Memory in use')),
    go: tile(t('Goroutines')),
  };

  const chart = new TrafficChart(120000);
  scope.add(() => chart.destroy());
  const samples = new Table({
    caption: t('Traffic, last two minutes'),
    key: (x) => x.t,
    columns: [
      { id: 't', label: t('Time'), render: (x) => fmtTime(x.t) },
      { id: 'up', label: t('Upload'), align: 'r', render: (x) => fmtSpeed(x.up) },
      { id: 'down', label: t('Download'), align: 'r', render: (x) => fmtSpeed(x.down) },
    ],
  });
  samples.el.hidden = true;
  const tableBtn = h('button', { type: 'button', class: 'btn small', 'aria-pressed': 'false' }, t('Table'));
  tableBtn.addEventListener('click', () => {
    const asTable = tableBtn.getAttribute('aria-pressed') !== 'true';
    tableBtn.setAttribute('aria-pressed', String(asTable));
    chart.el.hidden = asTable;
    samples.el.hidden = !asTable;
    paint();
  });

  const byOutbound = new Table({
    name: 'overview.outbounds',
    caption: t('Traffic by outbound'),
    key: (r) => r.tag,
    sort: { col: 'down', dir: 'descending' },
    empty: t('No connections.'),
    columns: [
      { id: 'tag', label: t('Outbound'), sort: (r) => r.tag, render: (r) => r.tag },
      { id: 'n', label: t('Connections'), align: 'r', sort: (r) => r.n, render: (r) => fmtNum(r.n) },
      { id: 'up', label: t('↑ Speed'), align: 'r', sort: (r) => r.up, render: (r) => fmtSpeed(r.up) },
      { id: 'down', label: t('↓ Speed'), align: 'r', sort: (r) => r.down, render: (r) => fmtSpeed(r.down) },
    ],
  });

  const uptime = h('span', { class: 'num' }, '—');
  const info = app.version;
  const system = card(t('Instance'), kv([
    [t('Version'), `Xray ${info.version}`],
    [t('Platform'), `${info.os}/${info.arch} · ${info.go}`],
    [t('Started'), fmtDateTime(new Date(info.startedAt))],
    [t('Uptime'), uptime],
  ]));

  main.append(
    pageHead(t('Overview')),
    h('dl', { class: 'tiles' }, Object.values(tiles).map((x) => x.el)),
    h('section', { class: 'card', 'aria-label': t('Traffic') },
      h('h2', {}, t('Traffic'),
        h('span', { class: 'legend' },
          h('span', {}, h('span', { class: 'key up', 'aria-hidden': 'true' }), t('Upload')),
          h('span', {}, h('span', { class: 'key down', 'aria-hidden': 'true' }), t('Download'))),
        h('span', { class: 'spacer' }), tableBtn),
      chart.el, samples.el),
    h('div', { class: 'grid-2' }, card(t('Traffic by outbound'), byOutbound.el), system));

  function paint() {
    const x = traffic.latest;
    uptime.textContent = fmtDuration(info.uptime + (Date.now() - app.versionAt) / 1000);
    if (!x) return;
    tiles.up.set(fmtSpeed(x.up));
    tiles.down.set(fmtSpeed(x.down));
    tiles.upTotal.set(fmtBytes(x.upTotal));
    tiles.downTotal.set(fmtBytes(x.downTotal));
    tiles.conns.set(fmtNum(x.connections));
    const recent = traffic.window(120000);
    if (!chart.el.hidden) chart.draw(recent);
    else samples.update(recent.slice(-30).reverse());
  }
  traffic.subs.add(paint);
  scope.add(() => traffic.subs.delete(paint));
  paint();

  scope.live('/memory?interval=2000', (v) => {
    tiles.mem.set(fmtBytes(v.heapInuse));
    tiles.go.set(fmtNum(v.goroutines));
  });

  const speeds = new SpeedTracker();
  scope.live('/connections?interval=2000', (v) => {
    const groups = new Map();
    for (const c of speeds.update(v.connections || [])) {
      const tag = c.outbound || '—';
      const g = groups.get(tag) || { tag, n: 0, up: 0, down: 0 };
      g.n++;
      g.up += c.upSpeed;
      g.down += c.downSpeed;
      groups.set(tag, g);
    }
    byOutbound.update([...groups.values()]);
  });
}

// ---- connections

function Connections(main, scope) {
  const speeds = new SpeedTracker();
  let all = [];
  let filter = '';
  let paused = false;

  const count = h('span', { class: 'badge num' }, '0');
  const totals = h('span', { class: 'muted num' });
  const search = h('input', {
    type: 'search', placeholder: t('Filter: host, user, rule, outbound…'), 'aria-label': t('Filter connections'),
    spellcheck: 'false', autocomplete: 'off',
  });
  const pauseBtn = h('button', { type: 'button', class: 'btn', 'aria-pressed': 'false' }, t('Pause'));
  const closeBtn = button(t('Close shown'), () => closeShown(), { kind: 'danger', small: false });

  const routeSub = (c) => [c.balancer && `⚖ ${c.balancer}`, c.rule || (c.ruleIndex >= 0 ? `#${c.ruleIndex}` : t('default route'))]
    .filter(Boolean).join(' · ');
  const table = new Table({
    name: 'connections',
    caption: t('Connections'),
    key: (c) => c.id,
    sort: { col: 'age', dir: 'ascending' },
    empty: t('No connections.'),
    columns: [
      { id: 'host', label: t('Host'), class: 'ellipsis', sort: (c) => c.host, render: (c) => c.host, sub: (c) => (c.target !== c.host ? c.target : ''), title: (c) => c.target },
      { id: 'net', label: t('Network'), sort: (c) => c.network + (c.protocol || ''), render: (c) => c.network, sub: (c) => c.protocol },
      { id: 'source', label: t('Source'), sort: (c) => c.user || c.source || '', render: (c) => c.user || c.source || '—', sub: (c) => (c.user ? c.source : '') },
      { id: 'inbound', label: t('Inbound'), sort: (c) => c.inbound || '', render: (c) => c.inbound || '—' },
      { id: 'route', label: t('Route'), sort: (c) => c.outbound || '', render: (c) => c.outbound || '—', sub: routeSub },
      { id: 'upSpeed', label: t('↑ Speed'), align: 'r', sort: (c) => c.upSpeed, render: (c) => fmtSpeed(c.upSpeed) },
      { id: 'downSpeed', label: t('↓ Speed'), align: 'r', sort: (c) => c.downSpeed, render: (c) => fmtSpeed(c.downSpeed) },
      { id: 'up', label: t('↑ Total'), align: 'r', sort: (c) => c.upload, render: (c) => fmtBytes(c.upload) },
      { id: 'down', label: t('↓ Total'), align: 'r', sort: (c) => c.download, render: (c) => fmtBytes(c.download) },
      { id: 'age', label: t('Age'), align: 'r', sort: (c) => -Date.parse(c.start), render: (c) => fmtDuration((Date.now() - Date.parse(c.start)) / 1000) },
      {
        id: 'actions', label: t('Actions'), class: 'actions', static: true,
        render: (c) => button('✕', () => api('DELETE', `/connections/${c.id}`).catch(fail), { kind: 'danger', aria: t('Close connection to {0}', c.host), title: t('Close') }),
      },
    ],
  });

  const haystack = (c) => [c.host, c.target, c.source, c.user, c.inbound, c.outbound, c.balancer, c.rule, c.protocol, c.network]
    .filter(Boolean).join(' ').toLowerCase();
  const shown = () => (filter ? all.filter((c) => haystack(c).includes(filter)) : all);

  function render() {
    const rows = shown();
    table.update(rows);
    count.textContent = filter ? `${fmtNum(rows.length)} / ${fmtNum(all.length)}` : fmtNum(all.length);
    closeBtn.disabled = rows.length === 0;
  }

  async function closeShown() {
    const rows = table.rows; // exactly what is on screen, paused or not
    if (!rows.length) return;
    const ok = await ask({
      title: t('Close {0} connections?', fmtNum(rows.length)),
      text: filter ? t('The connections matching “{0}” are closed.', search.value.trim()) : t('Every connection is closed.'),
      confirm: t('Close'),
    });
    if (!ok) return;
    try {
      let closed = 0;
      if (!filter) {
        closed = (await api('DELETE', '/connections')).closed;
      } else {
        await pool(rows, 8, async (c) => {
          try {
            await api('DELETE', `/connections/${c.id}`);
            closed++;
          } catch (e) {
            if (e.status !== 404) throw e; // it ended meanwhile
          }
        });
      }
      toast(t('Closed {0} connections.', fmtNum(closed)));
    } catch (e) {
      fail(e);
    }
  }

  search.addEventListener('input', () => {
    filter = search.value.trim().toLowerCase();
    render();
  });
  pauseBtn.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.setAttribute('aria-pressed', String(paused));
    if (!paused) render();
  });

  main.append(
    pageHead(t('Connections'), count, totals, h('span', { class: 'spacer' }), search, pauseBtn, closeBtn),
    h('div', { class: 'card' }, table.el));

  scope.live('/connections', (v) => {
    all = speeds.update(v.connections || []);
    totals.textContent = t('Total ↑ {0} ↓ {1}', fmtBytes(v.uploadTotal), fmtBytes(v.downloadTotal));
    if (!paused) render();
  });
  render();
}

// ---- outbounds

function Outbounds(main, scope) {
  const results = new Map(); // tag → {testing} | {delay} | {error}

  const healthCell = (o) => {
    const hv = o.health;
    if (!hv) return h('span', { class: 'muted', title: t('No observatory') }, '—');
    if (!hv.alive) return statusText('critical', t('Down'), hv.lastError);
    return statusText(delayClass(hv.delay ?? 0), `${hv.delay ?? '?'} ms`);
  };
  const testCell = (r) => {
    if (!r) return h('span', { class: 'muted' }, '—');
    if (r.testing) return h('span', { class: 'muted' }, t('Testing…'));
    if (r.error) return statusText('critical', t('Failed'), r.error);
    return statusText(delayClass(r.delay), `${r.delay} ms`);
  };
  const testSort = (r) => (!r || r.testing ? 3e9 : r.error ? 2e9 : r.delay);

  const table = new Table({
    name: 'outbounds',
    caption: t('Outbounds'),
    key: (o) => o.tag,
    columns: [
      { id: 'tag', label: t('Tag'), sort: (o) => o.tag, render: (o) => [o.tag, o.default && ' ', o.default && h('span', { class: 'badge accent' }, t('default'))] },
      { id: 'protocol', label: t('Protocol'), sort: (o) => o.protocol, render: (o) => o.protocol },
      { id: 'health', label: t('Health'), sort: (o) => (o.health ? (o.health.alive ? o.health.delay ?? 0 : 2e9) : 3e9), render: healthCell },
      { id: 'test', label: t('Last test'), sort: (o) => testSort(results.get(o.tag)), render: (o) => testCell(results.get(o.tag)) },
      { id: 'conns', label: t('Connections'), align: 'r', sort: (o) => o.connections, render: (o) => fmtNum(o.connections) },
      {
        id: 'actions', label: t('Actions'), class: 'actions', static: true,
        render: (o) => [
          button(t('Test'), () => test(o.tag), { of: o.tag }),
          button(t('Details'), () => get(`/outbounds/${seg(o.tag)}`).then((v) => showJSON(o.tag, v), fail), { of: o.tag }),
          button(t('Delete'), () => remove(o.tag), { kind: 'danger', of: o.tag }),
        ],
      },
    ],
  });

  const repaint = () => table.update(table.rows);
  async function load() {
    try { table.update(await get('/outbounds')); } catch (e) { fail(e); }
  }
  async function test(tag) {
    results.set(tag, { testing: true });
    repaint();
    try {
      const v = await get(`/outbounds/${seg(tag)}/delay`);
      results.set(tag, { delay: v.delay });
    } catch (e) {
      results.set(tag, { error: e.message });
    }
    repaint();
  }
  async function remove(tag) {
    const ok = await ask({
      title: t('Delete outbound {0}?', tag),
      text: t('It is removed from the running instance; the configuration file is not changed.'),
      confirm: t('Delete'),
    });
    if (!ok) return;
    try {
      await api('DELETE', `/outbounds/${seg(tag)}`);
      toast(t('Deleted {0}.', tag));
      load();
    } catch (e) { fail(e); }
  }

  const testAll = button(t('Test all'), async () => {
    const tags = table.rows.map((o) => o.tag);
    let done = 0;
    testAll.disabled = true;
    testAll.textContent = t('Testing {0}/{1}', 0, tags.length);
    await pool(tags, 6, async (tag) => {
      await test(tag);
      testAll.textContent = t('Testing {0}/{1}', ++done, tags.length);
    });
    testAll.disabled = false;
    testAll.textContent = t('Test all');
  }, { small: false });
  const add = button(t('Add'), () => jsonDialog({
    title: t('Add outbound'),
    hint: t('Written as in config.json: one object, a list, or {"outbounds": [...]}.'),
    template: {
      tag: 'new-proxy',
      protocol: 'vless',
      settings: { address: 'example.com', port: 443, id: randomUUID(), encryption: 'none' },
      streamSettings: { network: 'tcp', security: 'tls' },
    },
    send: async (body) => {
      const v = await api('POST', '/outbounds', body);
      toast(t('Added {0}.', v.added.join(', ')));
      load();
    },
  }), { kind: 'primary', small: false });

  main.append(
    pageHead(t('Outbounds'), h('span', { class: 'spacer' }), testAll, add),
    h('div', { class: 'card' }, table.el));
  load();
  scope.every(5000, load);
  scope.onResume(load);
}

// ---- routing

function Routing(main, scope) {
  // Where does it go?
  const target = h('input', { type: 'text', name: 'target', required: true, placeholder: 'www.example.com:443', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off' });
  const network = h('select', { name: 'network' }, h('option', { value: 'tcp' }, 'TCP'), h('option', { value: 'udp' }, 'UDP'));
  const inbound = h('select', { name: 'inbound' }, h('option', { value: '' }, t('Any inbound')));
  get('/inbounds').then((list) => inbound.append(...list.map((i) => h('option', { value: i.tag }, i.tag))), () => {});
  const routeResult = h('div', { class: 'result', hidden: true, 'aria-live': 'polite' });
  const routeForm = h('form', { class: 'row' },
    h('label', { class: 'field' }, h('span', {}, t('Target')), target),
    h('label', { class: 'field' }, h('span', {}, t('Network')), network),
    h('label', { class: 'field' }, h('span', {}, t('Inbound')), inbound),
    h('button', { type: 'submit', class: 'btn primary' }, t('Check')));
  routeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const v = await get(query('/route', { target: target.value.trim(), network: network.value, inbound: inbound.value }));
      const rule = v.rule
        ? [`#${v.rule.index}${v.rule.ruleTag ? ` · ${v.rule.ruleTag}` : ''}`, v.rule.match && h('span', { class: 'sub mono' }, v.rule.match)]
        : h('span', { class: 'muted' }, t('No rule matched: the default outbound.'));
      routeResult.replaceChildren(kv([
        [t('Target'), `${v.target} (${v.network})`],
        [t('Outbound'), [v.outbound || '—', v.default && ' ', v.default && h('span', { class: 'badge accent' }, t('default'))]],
        v.balancer && [t('Balancer'), v.balancer],
        [t('Rule'), rule],
        v.note && [t('Note'), v.note],
      ]));
      routeResult.hidden = false;
    } catch (x) { fail(x); }
  });

  // DNS lookup
  const name = h('input', { type: 'text', name: 'name', required: true, placeholder: 'www.example.com', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off' });
  const type = h('select', { name: 'type' }, h('option', { value: '' }, 'A + AAAA'), h('option', { value: 'A' }, 'A'), h('option', { value: 'AAAA' }, 'AAAA'));
  const dnsResult = h('div', { class: 'result', hidden: true, 'aria-live': 'polite' });
  const dnsForm = h('form', { class: 'row' },
    h('label', { class: 'field' }, h('span', {}, t('Name')), name),
    h('label', { class: 'field' }, h('span', {}, t('Type')), type),
    h('button', { type: 'submit', class: 'btn primary' }, t('Look up')));
  const list = (items) => (items?.length ? items.join('\n') : h('span', { class: 'muted' }, t('none')));
  dnsForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    let v;
    try {
      v = await get(query('/dns', { name: name.value.trim(), type: type.value }));
    } catch (x) {
      if (!x.body?.name) { fail(x); return; }
      v = x.body; // a failed lookup still says how it was attempted
    }
    dnsResult.replaceChildren(h('div', { class: 'mono' }, kv([
      v.error && [t('Error'), h('span', { class: 'error-text' }, v.error)],
      v.ips && [t('Addresses'), list(v.ips)],
      v.ttl != null && [t('TTL'), `${v.ttl}s`],
      v.hosts && [t('Static hosts'), list(v.hosts)],
      v.rules && [t('DNS rules'), list(v.rules)],
      v.servers && [t('Servers, in order'), list(v.servers)],
    ])));
    dnsResult.hidden = false;
  });

  // Balancers
  const balancers = h('div', {});
  const tested = new Map(); // balancer → Map(member → result)
  async function loadBalancers() {
    let list;
    try { list = await get('/balancers'); } catch (e) { fail(e); return; }
    if (!list.length) {
      balancers.replaceChildren(h('p', { class: 'empty' }, t('No balancers.')));
      return;
    }
    balancers.replaceChildren(...list.map(balancerView));
  }
  function balancerView(b) {
    const results = tested.get(b.tag) || new Map();
    const member = (m) => {
      const r = results.get(m);
      const pinned = b.override === m;
      return h('li', { class: pinned ? 'chip pinned' : 'chip' },
        h('span', {}, m),
        b.principle?.includes(m) && h('span', { class: 'badge' }, t('preferred')),
        r && (r.error ? statusText('critical', t('Failed'), r.error) : statusText(delayClass(r.delay), `${r.delay} ms`)),
        button(pinned ? t('Unpin') : t('Pin'), () => pin(b.tag, pinned ? '' : m), { aria: pinned ? t('Unpin {0}', m) : t('Pin {0}', m) }));
    };
    const testBtn = button(t('Test members'), async () => {
      testBtn.disabled = true;
      try {
        const v = await get(`/balancers/${seg(b.tag)}/delay`);
        tested.set(b.tag, new Map(v.results.map((r) => [r.tag, r])));
        loadBalancers();
      } catch (e) {
        fail(e);
        testBtn.disabled = false;
      }
    });
    return h('section', { class: 'result' },
      h('div', { class: 'row' },
        h('h3', {}, b.tag),
        h('span', { class: 'badge' }, b.strategy),
        b.override && h('span', { class: 'badge accent' }, t('Pinned to {0}', b.override)),
        h('span', { class: 'spacer' }), testBtn),
      kv([
        [t('Selectors'), b.selectors?.join(', ') || '—'],
        b.fallback && [t('Fallback'), b.fallback],
      ]),
      h('ul', { class: 'chips', 'aria-label': t('Outbounds') }, (b.members || []).map(member)));
  }
  async function pin(tag, outbound) {
    try {
      if (outbound) {
        await api('PUT', `/balancers/${seg(tag)}/override`, { outbound });
        toast(t('Pinned {0} to {1}.', tag, outbound));
      } else {
        await api('DELETE', `/balancers/${seg(tag)}/override`);
        toast(t('Unpinned {0}.', tag));
      }
      loadBalancers();
    } catch (e) { fail(e); }
  }

  // Rules
  const rules = new Table({
    caption: t('Rules'),
    key: (r) => `${r.index}|${r.ruleTag || ''}|${r.match || ''}|${r.outboundTag || r.balancerTag || ''}`,
    empty: t('No rules.'),
    columns: [
      { id: 'index', label: '#', align: 'r', render: (r) => String(r.index) },
      { id: 'tag', label: t('Tag'), render: (r) => r.ruleTag || '—' },
      { id: 'match', label: t('Match'), class: 'ellipsis mono', render: (r) => r.match || '—', title: (r) => r.match },
      { id: 'to', label: t('To'), render: (r) => (r.balancerTag ? `⚖ ${r.balancerTag}` : r.outboundTag || '—') },
      {
        id: 'actions', label: t('Actions'), class: 'actions', static: true,
        render: (r) => r.ruleTag && button(t('Delete'), () => removeRule(r.ruleTag), { kind: 'danger', of: r.ruleTag }),
      },
    ],
  });
  async function loadRules() {
    try { rules.update(await get('/rules')); } catch (e) { fail(e); }
  }
  async function removeRule(tag) {
    const ok = await ask({
      title: t('Delete rule {0}?', tag),
      text: t('It is removed from the running instance; the configuration file is not changed.'),
      confirm: t('Delete'),
    });
    if (!ok) return;
    try {
      await api('DELETE', `/rules/${seg(tag)}`);
      toast(t('Deleted {0}.', tag));
      loadRules();
    } catch (e) { fail(e); }
  }
  const addRules = button(t('Add rules'), () => jsonDialog({
    title: t('Add rules'),
    hint: t('Rules as written in "routing": one rule, a list, or {"rules": [...], "balancers": [...]}. They are appended.'),
    template: { ruleTag: 'my-rule', domain: ['domain:example.com'], outboundTag: 'direct' },
    send: async (body) => {
      await api('POST', '/rules', body);
      toast(t('Updated.'));
      loadRules();
      loadBalancers();
    },
  }));

  main.append(
    pageHead(t('Routing')),
    h('div', { class: 'grid-2' },
      card(t('Where does it go?'), routeForm, routeResult),
      card(t('DNS lookup'), dnsForm, dnsResult)),
    card(t('Balancers'), balancers),
    (() => {
      const c = card(t('Rules'), rules.el);
      c.querySelector('h2').append(h('span', { class: 'spacer' }), addRules);
      return c;
    })());
  loadBalancers();
  loadRules();
  scope.every(10000, loadBalancers);
  scope.onResume(() => { loadBalancers(); loadRules(); });
}

// ---- inbounds

function userTemplate(protocol) {
  const email = `user-${randomSecret(3).replace(/[^a-z0-9]/gi, '').toLowerCase() || 'new'}@example.com`;
  switch (protocol) {
    case 'vless': return { id: randomUUID(), email };
    case 'vmess': return { id: randomUUID(), email };
    case 'trojan': return { password: randomSecret(), email };
    case 'shadowsocks': return { password: randomSecret(), email };
    case 'hysteria': return { auth: randomSecret(), email };
    default: return { email };
  }
}

function Inbounds(main, scope) {
  let selected = null; // {tag, protocol}
  const usersCard = h('div', { hidden: true });
  let usersTable = null;

  const table = new Table({
    name: 'inbounds',
    caption: t('Inbounds'),
    key: (i) => i.tag,
    columns: [
      { id: 'tag', label: t('Tag'), sort: (i) => i.tag, render: (i) => i.tag },
      { id: 'protocol', label: t('Protocol'), sort: (i) => i.protocol, render: (i) => i.protocol },
      { id: 'listen', label: t('Listen'), class: 'mono', sort: (i) => i.listen || '', render: (i) => i.listen || '—' },
      { id: 'port', label: t('Port'), align: 'r', sort: (i) => parseInt(i.port, 10) || 0, render: (i) => i.port || '—' },
      { id: 'users', label: t('Users'), align: 'r', sort: (i) => i.users ?? -1, render: (i) => (i.users == null ? '—' : fmtNum(i.users)) },
      { id: 'conns', label: t('Connections'), align: 'r', sort: (i) => i.connections, render: (i) => fmtNum(i.connections) },
      {
        id: 'actions', label: t('Actions'), class: 'actions', static: true,
        render: (i) => [
          i.users != null && button(t('Users'), () => showUsers(i.tag, i.protocol), { of: i.tag }),
          button(t('Details'), () => get(`/inbounds/${seg(i.tag)}`).then((v) => showJSON(i.tag, v), fail), { of: i.tag }),
          button(t('Delete'), () => remove(i.tag), { kind: 'danger', of: i.tag }),
        ],
      },
    ],
  });

  async function load() {
    try { table.update(await get('/inbounds')); } catch (e) { fail(e); }
    loadUsers();
  }
  async function remove(tag) {
    const ok = await ask({
      title: t('Delete inbound {0}?', tag),
      text: t('It is removed from the running instance; the configuration file is not changed.'),
      confirm: t('Delete'),
    });
    if (!ok) return;
    try {
      await api('DELETE', `/inbounds/${seg(tag)}`);
      toast(t('Deleted {0}.', tag));
      if (selected?.tag === tag) hideUsers();
      load();
    } catch (e) { fail(e); }
  }

  function hideUsers() {
    selected = null;
    usersTable = null;
    usersCard.hidden = true;
    usersCard.replaceChildren();
  }

  function showUsers(tag, protocol) {
    selected = { tag, protocol };
    const users = `/inbounds/${seg(tag)}/users`;
    usersTable = new Table({
      name: 'users',
      caption: t('Users of {0}', tag),
      key: (u) => u.email,
      empty: t('No users.'),
      columns: [
        { id: 'email', label: t('Email'), sort: (u) => u.email, render: (u) => u.email || '—' },
        { id: 'level', label: t('Level'), align: 'r', sort: (u) => u.level, render: (u) => String(u.level) },
        { id: 'up', label: t('Uploaded'), align: 'r', sort: (u) => u.up, render: (u) => fmtBytes(u.up) },
        { id: 'down', label: t('Downloaded'), align: 'r', sort: (u) => u.down, render: (u) => fmtBytes(u.down) },
        { id: 'online', label: t('Online IPs'), sort: (u) => u.online.length, render: (u) => (u.online.length ? u.online.map((o) => o.ip).join(', ') : '—') },
        {
          id: 'actions', label: t('Actions'), class: 'actions', static: true,
          render: (u) => [
            button(t('Disconnect'), () => api('DELETE', query('/connections', { user: u.email }))
              .then((v) => toast(t('Closed {0} connections.', fmtNum(v.closed))), fail), { of: u.email }),
            button(t('Remove'), async () => {
              const ok = await ask({ title: t('Remove user {0}?', u.email), text: t('The user is removed and its connections are closed.'), confirm: t('Remove') });
              if (!ok) return;
              try {
                await api('DELETE', `${users}/${seg(u.email)}`);
                toast(t('Removed {0}.', u.email));
                load();
              } catch (e) { fail(e); }
            }, { kind: 'danger', of: u.email }),
          ],
        },
      ],
    });
    const addUser = button(t('Add user'), () => jsonDialog({
      title: t('Add user'),
      hint: t('One entry of "clients" as written in config.json, or a list of them. Each needs an email.'),
      template: userTemplate(protocol),
      send: async (body) => {
        const v = await api('POST', users, body);
        toast(t('Added {0}.', v.added.join(', ')));
        load();
      },
    }), { kind: 'primary' });
    const c = card(t('Users of {0}', tag), usersTable.el);
    c.querySelector('h2').append(h('span', { class: 'spacer' }), addUser, button(t('Hide'), hideUsers));
    usersCard.replaceChildren(c);
    usersCard.hidden = false;
    loadUsers().then(() => c.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }));
  }

  async function loadUsers() {
    if (!selected) return;
    const { tag } = selected;
    const table = usersTable;
    try {
      const [users, stats, online] = await Promise.all([
        get(`/inbounds/${seg(tag)}/users`),
        get('/stats').catch(() => null),
        get('/stats/online').catch(() => null),
      ]);
      if (table !== usersTable) return; // another inbound was opened meanwhile
      table.update(users.map((u) => ({
        ...u,
        up: stats?.user?.[u.email]?.uplink ?? 0,
        down: stats?.user?.[u.email]?.downlink ?? 0,
        online: online?.[u.email] ?? [],
      })));
    } catch (e) { fail(e); }
  }

  const add = button(t('Add'), () => jsonDialog({
    title: t('Add inbound'),
    hint: t('Written as in config.json: one object, a list, or {"inbounds": [...]}.'),
    template: { tag: 'socks-2', listen: '127.0.0.1', port: 10809, protocol: 'socks', settings: { udp: true } },
    send: async (body) => {
      const v = await api('POST', '/inbounds', body);
      toast(t('Added {0}.', v.added.join(', ')));
      load();
    },
  }), { kind: 'primary', small: false });

  main.append(
    pageHead(t('Inbounds'), h('span', { class: 'spacer' }), add),
    h('div', { class: 'card' }, table.el),
    usersCard);
  load();
  scope.every(5000, load);
  scope.onResume(load);
}

// ---- logs

function Logs(main, scope) {
  const MAX = 2000;
  let level = prefs.get('logs.level') || 'info';
  let filter = '';
  let paused = false;
  let entries = [];
  let queue = [];
  let frame = 0;
  let live = null;

  const listEl = h('ol', { class: 'logs', tabindex: '0', 'aria-label': t('Log lines') });
  const levelSel = h('select', { 'aria-label': t('Level filter') },
    ['error', 'warning', 'info', 'debug'].map((l) => h('option', { value: l }, l)));
  levelSel.value = level;
  const search = h('input', { type: 'search', placeholder: t('Filter lines'), 'aria-label': t('Filter lines'), spellcheck: 'false' });
  const follow = h('input', { type: 'checkbox', checked: true });
  const pauseBtn = h('button', { type: 'button', class: 'btn', 'aria-pressed': 'false' }, t('Pause'));
  const clearBtn = button(t('Clear'), () => { entries = []; listEl.replaceChildren(); }, { small: false });

  const matches = (e) => !filter || e.message.toLowerCase().includes(filter) || e.level.includes(filter);
  const line = (e) => h('li', { class: 'log-line' },
    h('time', { class: 'time', datetime: e.time }, fmtTime(new Date(e.time))),
    h('span', { class: `lvl ${e.level}` }, e.level),
    h('span', {}, e.message));

  function flush() {
    frame = 0;
    if (paused || !queue.length) return;
    const batch = queue;
    queue = [];
    const atBottom = listEl.scrollTop + listEl.clientHeight >= listEl.scrollHeight - 40;
    entries.push(...batch);
    if (entries.length > MAX) entries.splice(0, entries.length - MAX);
    listEl.append(...batch.filter(matches).map(line));
    while (listEl.childElementCount > MAX) listEl.firstElementChild.remove();
    if (follow.checked && atBottom) listEl.scrollTop = listEl.scrollHeight;
  }
  function add(batch) {
    queue.push(...batch);
    if (queue.length > MAX) queue.splice(0, queue.length - MAX);
    if (!frame) frame = requestAnimationFrame(flush);
  }
  function rerender() {
    listEl.replaceChildren(...entries.filter(matches).map(line));
    listEl.scrollTop = listEl.scrollHeight;
  }

  async function connect() {
    if (live) scope.drop(live);
    entries = [];
    queue = [];
    listEl.replaceChildren();
    // Stream first and buffer, then fetch the backlog, so that nothing falls
    // between the two.
    let early = [];
    let ready = false;
    live = scope.live(`/logs?level=${level}`, (e) => { if (ready) add([e]); else early.push(e); });
    try {
      const backlog = await get(`/logs?level=${level}`);
      const lastTime = backlog.length ? backlog.at(-1).time : '';
      add(backlog);
      add(early.filter((e) => e.time > lastTime));
    } catch (e) { fail(e); }
    early = [];
    ready = true;
    requestAnimationFrame(() => { listEl.scrollTop = listEl.scrollHeight; });
  }

  levelSel.addEventListener('change', () => {
    level = levelSel.value;
    prefs.set('logs.level', level);
    connect();
  });
  search.addEventListener('input', () => {
    filter = search.value.trim().toLowerCase();
    rerender();
  });
  pauseBtn.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.setAttribute('aria-pressed', String(paused));
    pauseBtn.textContent = paused ? t('Resume') : t('Pause');
    if (!paused) flush();
  });
  scope.add(() => cancelAnimationFrame(frame));

  main.append(
    pageHead(t('Logs'), h('span', { class: 'spacer' }), levelSel, search,
      h('label', { class: 'check' }, follow, t('Follow')), pauseBtn, clearBtn),
    listEl,
    h('p', { class: 'hint' }, t('Lines below the configured "loglevel" are never produced.')));
  connect();
}

// ---------------------------------------------------------------- shell

const PAGES = [
  ['overview', 'Overview', Overview],
  ['connections', 'Connections', Connections],
  ['outbounds', 'Outbounds', Outbounds],
  ['routing', 'Routing', Routing],
  ['inbounds', 'Inbounds', Inbounds],
  ['logs', 'Logs', Logs],
];

const darkQuery = matchMedia('(prefers-color-scheme: dark)');

function setScheme(value) {
  prefs.set('color-scheme', value === 'system' ? null : value);
  applyScheme();
}
function applyScheme() {
  const v = prefs.get('color-scheme');
  document.querySelector('meta[name="color-scheme"]').content = v === 'light' || v === 'dark' ? v : 'light dark';
}

function settingsMenu() {
  const scheme = prefs.get('color-scheme') || 'system';
  const systemLabel = h('span', {});
  const paintSystem = () => { systemLabel.textContent = t('System ({0})', darkQuery.matches ? t('dark') : t('light')); };
  paintSystem();
  darkQuery.addEventListener('change', paintSystem);

  const radio = (group, value, label, checked, onchange) => h('label', {},
    h('input', { type: 'radio', name: group, value, checked, onchange }), label);
  const menu = h('div', { id: 'settings', class: 'menu', popover: 'auto' },
    h('fieldset', {},
      h('legend', {}, t('Appearance')),
      radio('scheme', 'system', systemLabel, scheme === 'system', () => setScheme('system')),
      radio('scheme', 'light', t('Light'), scheme === 'light', () => setScheme('light')),
      radio('scheme', 'dark', t('Dark'), scheme === 'dark', () => setScheme('dark'))),
    h('fieldset', {},
      h('legend', {}, t('Language')),
      radio('lang', 'zh', '中文', lang === 'zh', () => app.setLang('zh')),
      radio('lang', 'en', 'English', lang === 'en', () => app.setLang('en'))),
    auth.secret && [
      h('hr'),
      button(t('Forget the secret'), () => {
        auth.secret = '';
        location.reload();
      }, { small: false }),
    ]);
  return menu;
}

const app = {
  root: document.getElementById('root'),
  version: null,
  scope: null,
  trafficLive: null,
  signedOut: false,

  async start() {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    this.signedOut = false;
    try {
      this.version = await get('/version');
      this.versionAt = Date.now();
    } catch (e) {
      if (e.status !== 401) this.unreachable(e);
      return;
    }
    this.shell();
    this.trafficLive = new Live('/traffic', (v) => traffic.push(v), (state) => this.liveState(state)).start();
    traffic.subs.add(() => this.paintLive());
    this.route();
  },

  shell() {
    const nav = h('nav', { class: 'tabs', 'aria-label': t('Sections') },
      h('ul', {}, PAGES.map(([id, label]) => h('li', {}, h('a', { href: `#/${id}`, 'data-page': id }, t(label))))));
    this.liveEl = h('span', { class: 'live num', 'data-state': 'connecting' }, t('Connecting…'));
    const settingsBtn = h('button', {
      type: 'button', class: 'btn settings-btn', popovertarget: 'settings', 'aria-label': t('Settings'), title: t('Settings'),
    }, '⚙');
    this.main = h('main', { id: 'main', tabindex: '-1' });
    toastBox = h('div', { class: 'toasts', popover: 'manual', role: 'status' });
    this.nav = nav;
    this.root.replaceChildren(h('div', { class: 'app' },
      h('header', { class: 'top' },
        h('div', { class: 'brand' }, 'Xray', h('small', {}, this.version.version)),
        nav,
        h('div', { class: 'top-actions' }, this.liveEl, settingsBtn, settingsMenu())),
      this.main), toastBox);
  },

  liveState(state) {
    this.streamState = state;
    if (!this.liveEl) return;
    this.liveEl.dataset.state = state;
    if (state !== 'on') this.liveEl.textContent = state === 'down' ? t('Disconnected') : t('Connecting…');
    else this.paintLive();
  },

  paintLive() {
    const x = traffic.latest;
    if (!this.liveEl || this.liveEl.dataset.state !== 'on' || !x) return;
    this.liveEl.textContent = `↑ ${fmtSpeed(x.up)}  ↓ ${fmtSpeed(x.down)}`;
  },

  route(focus = false) {
    if (!this.main) return;
    const id = location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
    const page = PAGES.find((p) => p[0] === id) || PAGES[0];
    this.scope?.dispose();
    this.scope = new Scope();
    for (const dlg of document.querySelectorAll('dialog[open]')) dlg.close();
    this.main.replaceChildren();
    for (const a of this.nav.querySelectorAll('a')) {
      if (a.dataset.page === page[0]) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    document.title = `${t(page[1])} · Xray`;
    page[2](this.main, this.scope);
    if (focus) this.main.focus({ preventScroll: true });
  },

  setLang(value) {
    lang = value;
    prefs.set('lang', value);
    document.documentElement.lang = value === 'zh' ? 'zh-CN' : 'en';
    setFormats();
    this.shell();
    this.liveState(this.streamState);
    this.route();
  },

  teardown() {
    this.scope?.dispose();
    this.scope = null;
    this.trafficLive?.stop();
    this.trafficLive = null;
    traffic.subs.clear();
    this.main = null;
    this.liveEl = null;
    toastBox = null;
    for (const dlg of document.querySelectorAll('dialog')) dlg.remove();
  },

  unauthorized() {
    if (this.signedOut) return;
    this.signedOut = true;
    this.teardown();
    this.login(auth.secret ? t('The secret is wrong or missing.') : '');
  },

  login(message) {
    const input = h('input', { type: 'password', name: 'secret', id: 'secret', required: true, autocomplete: 'off' });
    const err = h('p', { class: 'error-text', role: 'alert' }, message);
    const submit = h('button', { type: 'submit', class: 'btn primary' }, t('Sign in'));
    const form = h('form', {},
      h('h1', {}, 'Xray'),
      h('p', { class: 'hint' }, t('This instance asks for the secret set in "api.secret".')),
      h('label', { class: 'field', for: 'secret' }, h('span', {}, t('Secret')), input),
      err, submit);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      submit.disabled = true;
      err.textContent = '';
      try {
        const res = await fetch(BASE + '/version', { headers: { Authorization: 'Bearer ' + input.value } });
        if (res.status === 401) {
          err.textContent = t('The secret is wrong or missing.');
          return;
        }
        auth.secret = input.value;
        this.start();
      } catch (x) {
        err.textContent = t('Cannot reach Xray: {0}', x.message);
      } finally {
        submit.disabled = false;
      }
    });
    this.root.replaceChildren(h('div', { class: 'login' }, form));
    input.focus();
  },

  unreachable(e) {
    this.root.replaceChildren(h('div', { class: 'login' },
      h('div', { class: 'card' },
        h('h1', {}, t('Cannot reach Xray')),
        h('p', { class: 'error-text' }, e.message),
        button(t('Try again'), () => this.start(), { kind: 'primary', small: false }))));
  },
};

window.addEventListener('hashchange', () => app.route(true));
document.addEventListener('visibilitychange', () => {
  if (!app.scope) return;
  if (document.hidden) app.scope.pause();
  else app.scope.resume();
});
// Another tab changed the colour scheme or signed out: follow it.
window.addEventListener('storage', (e) => {
  if (e.key === 'xray.color-scheme') applyScheme();
  if (e.key === 'xray.secret' && !e.newValue) location.reload();
});

app.start();

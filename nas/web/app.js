'use strict';

// ==================== 认证 ====================
const AUTH_KEY = 'wrs_auth';

function getAuth() {
  return sessionStorage.getItem(AUTH_KEY); // base64(user:pass)
}

function setAuth(user, pass) {
  sessionStorage.setItem(AUTH_KEY, btoa(unescape(encodeURIComponent(user + ':' + pass))));
}

function clearAuth() {
  sessionStorage.removeItem(AUTH_KEY);
}

function decodeAuthUser(auth) {
  try {
    return decodeURIComponent(escape(atob(auth))).split(':')[0];
  } catch (_) {
    return '';
  }
}

// ==================== 请求封装 ====================
async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  const auth = getAuth();
  if (auth) headers['Authorization'] = 'Basic ' + auth;
  if (options.body !== undefined && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(path, Object.assign({}, options, { headers }));
  let data = null;
  try { data = await resp.json(); } catch (_) { /* 无 JSON 响应体 */ }
  if (resp.status === 401) {
    clearAuth();
    showLogin();
    throw new Error('需要登录');
  }
  if (!resp.ok) {
    throw new Error((data && data.msg) || ('HTTP ' + resp.status));
  }
  return data;
}

// ==================== UI 元素 ====================
const loginCard = document.getElementById('loginCard');
const loginForm = document.getElementById('loginForm');
const loginError = document.getElementById('loginError');
const mainSection = document.getElementById('mainSection');
const hostsEl = document.getElementById('hosts');
const connState = document.getElementById('connState');
const userInfo = document.getElementById('userInfo');
const logoutBtn = document.getElementById('logoutBtn');
const enrollCard = document.getElementById('enrollCard');
const enrollmentsEl = document.getElementById('enrollments');

function showLogin() {
  loginCard.hidden = false;
  mainSection.hidden = true;
  userInfo.textContent = '';
  logoutBtn.hidden = true;
  stopPolling();
}

function showMain(user) {
  loginCard.hidden = true;
  mainSection.hidden = false;
  userInfo.textContent = '已登录：' + user;
  logoutBtn.hidden = false;
  startPolling();
}

// ==================== 模态框与 Toast（替代原生 confirm/alert） ====================
// 原生 confirm/alert 一旦被浏览器勾选"阻止对话框"会静默失效（按钮永久失灵），
// 因此全部使用页面内自绘组件。
const modalOverlay = document.getElementById('modalOverlay');
const modalTitle = document.getElementById('modalTitle');
const modalBody = document.getElementById('modalBody');
const modalCancel = document.getElementById('modalCancel');
const modalConfirm = document.getElementById('modalConfirm');
const toastBox = document.getElementById('toastBox');

let modalOnConfirm = null;

function showModal({ title, bodyHTML, confirmText = '确认', danger = true, onConfirm }) {
  modalTitle.textContent = title;
  modalBody.innerHTML = bodyHTML;
  modalConfirm.textContent = confirmText;
  modalConfirm.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  modalOnConfirm = onConfirm;
  modalOverlay.hidden = false;
}

function closeModal() {
  modalOverlay.hidden = true;
  modalOnConfirm = null;
}

modalCancel.onclick = closeModal;
modalOverlay.onclick = ev => { if (ev.target === modalOverlay) closeModal(); };
modalConfirm.onclick = () => {
  const fn = modalOnConfirm;
  closeModal();
  if (fn) fn();
};
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape' && !modalOverlay.hidden) closeModal();
});

function showToast(msg, type = 'info') {
  const t = document.createElement('div');
  t.className = 'toast ' + type;
  t.textContent = msg;
  toastBox.appendChild(t);
  setTimeout(() => {
    t.classList.add('toast-out');
    setTimeout(() => t.remove(), 300);
  }, 3000);
}

// ==================== 轮询 ====================
let pollTimer = null;
let formState = null; // 重渲染时保留密码表单输入

function startPolling() {
  if (pollTimer) return;
  refreshAll();
  pollTimer = setInterval(refreshAll, 2000);
}

function stopPolling() {
  clearInterval(pollTimer);
  pollTimer = null;
}

async function refreshAll() {
  await Promise.all([refreshHosts(), refreshEnrollments()]);
}

async function refreshHosts() {
  try {
    const data = await api('/api/v1/hosts');
    connState.textContent = '已连接';
    connState.className = 'badge ok';
    renderHosts(data.hosts || []);
  } catch (_) {
    connState.textContent = '连接失败';
    connState.className = 'badge err';
  }
}

async function refreshEnrollments() {
  try {
    const data = await api('/api/v1/hosts/enrollments');
    renderEnrollments(data.enrollments || []);
  } catch (_) {
    enrollCard.hidden = true;
  }
}

// ==================== 审批面板 ====================
function renderEnrollments(list) {
  enrollmentsEl.innerHTML = '';
  const pending = list.filter(e => e.state === 'pending');
  if (pending.length === 0) {
    // 无待审批：面板保持可见并给出空状态提示（便于区分"没有申请"与"页面故障"）
    enrollCard.hidden = false;
    enrollmentsEl.innerHTML =
      '<div class="muted enroll-empty">✅ 暂无待审批主机。<br>' +
      '当有 Windows 主机首次开机发起证书申请时，会在 2 秒内显示在这里。</div>';
    return;
  }
  enrollCard.hidden = false;
  for (const e of pending) {
    const row = document.createElement('div');
    row.className = 'enroll-row';
    row.innerHTML = `
      <div class="enroll-info">
        <div><strong>${escapeHtml(e.hostname || '未知主机')}</strong></div>
        <div class="muted">MAC：<code>${escapeHtml(e.mac)}</code></div>
        <div class="muted">申请时间：${new Date(e.created_at).toLocaleString()}</div>
      </div>
      <div class="enroll-actions">
        <button class="btn btn-primary" data-approve="${escapeHtml(e.mac)}">批准</button>
        <button class="btn btn-danger" data-reject="${escapeHtml(e.mac)}">拒绝</button>
      </div>
    `;
    enrollmentsEl.appendChild(row);
  }
  enrollmentsEl.querySelectorAll('[data-approve]').forEach(btn => {
    btn.onclick = () => approveEnrollment(btn.getAttribute('data-approve'), btn);
  });
  enrollmentsEl.querySelectorAll('[data-reject]').forEach(btn => {
    btn.onclick = () => rejectEnrollment(btn.getAttribute('data-reject'), btn);
  });
}

async function approveEnrollment(mac, btn) {
  btn.disabled = true;
  try {
    await api(`/api/v1/hosts/enrollments/${encodeURIComponent(mac)}/approve`, { method: 'POST' });
    showToast(`${mac} 已批准，主机将自动领取证书`, 'ok');
    await refreshEnrollments();
  } catch (e) {
    showToast('批准失败：' + e.message, 'err');
    btn.disabled = false;
  }
}

async function rejectEnrollment(mac, btn) {
  btn.disabled = true;
  try {
    await api(`/api/v1/hosts/enrollments/${encodeURIComponent(mac)}/reject`, { method: 'POST' });
    showToast(`${mac} 已拒绝`, 'ok');
    await refreshEnrollments();
  } catch (e) {
    showToast('拒绝失败：' + e.message, 'err');
    btn.disabled = false;
  }
}


// ==================== 渲染 ====================
function stateText(s) {
  return { online: '在线', offline: '离线', pending_online: '唤醒中' }[s] || s;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function captureFormState() {
  const form = hostsEl.querySelector('[data-login]');
  if (!form) { formState = null; return; }
  // 记录焦点位置，重建后可恢复光标
  let focus = null;
  const active = document.activeElement;
  if (active && form.contains(active)) {
    const selector = active.classList.contains('login-user') ? '.login-user'
      : active.classList.contains('login-pass') ? '.login-pass' : null;
    if (selector) {
      focus = { selector, start: active.selectionStart || 0, end: active.selectionEnd || 0 };
    }
  }
  formState = {
    mac: form.getAttribute('data-login'),
    user: form.querySelector('.login-user').value,
    pass: form.querySelector('.login-pass').value,
    result: form.querySelector('.login-result').textContent,
    focus,
  };
}

function restoreFormState() {
  if (!formState) return;
  const form = hostsEl.querySelector(`[data-login="${formState.mac}"]`);
  if (!form) return;
  form.querySelector('.login-user').value = formState.user;
  form.querySelector('.login-pass').value = formState.pass;
  form.querySelector('.login-result').textContent = formState.result;
  if (formState.focus) {
    const el = form.querySelector(formState.focus.selector);
    if (el) {
      el.focus();
      try { el.setSelectionRange(formState.focus.start, formState.focus.end); } catch (_) { /* 忽略 */ }
    }
  }
}

// 更新单张卡片的状态信息（不触碰密码输入表单）
function updateHostCard(card, h) {
  if (!h) return;
  const dot = card.querySelector('.dot');
  const badge = card.querySelector('.host-head .badge');
  dot.className = 'dot ' + escapeHtml(h.state);
  badge.className = 'badge ' + escapeHtml(h.state);
  badge.textContent = stateText(h.state);
  const ips = (h.ips || []).join(', ') || '-';
  const lastSeen = h.last_seen ? new Date(h.last_seen).toLocaleString() : '-';
  const eventType = h.last_event ? h.last_event.type : '-';
  card.querySelector('.host-meta').innerHTML = `
    <div>MAC：<code>${escapeHtml(h.mac)}</code></div>
    <div>主机名：${escapeHtml(h.hostname || '-')}</div>
    <div>系统：${escapeHtml(h.os || '-')}</div>
    <div>IP：${escapeHtml(ips)}</div>
    <div>最近活动：${escapeHtml(lastSeen)}</div>
    <div class="muted">事件：${escapeHtml(eventType)}</div>
  `;
}

function renderHosts(hosts) {
  const currentCards = Array.from(hostsEl.querySelectorAll('.host-card'));
  const currentMacs = currentCards.map(c => c.getAttribute('data-mac'));
  const newMacs = hosts.map(h => h.mac);
  const sameSet = currentMacs.length === newMacs.length &&
    currentMacs.every(m => newMacs.includes(m));

  // 主机集合没变：只局部更新状态，不重建 DOM（输入框不受影响）
  if (sameSet) {
    const byMac = new Map(hosts.map(h => [h.mac, h]));
    for (const card of currentCards) {
      updateHostCard(card, byMac.get(card.getAttribute('data-mac')));
    }
    return;
  }

  // 主机增删：全量重建（保留表单输入与光标）
  captureFormState();
  hostsEl.innerHTML = '';
  for (const h of hosts) {
    const card = document.createElement('div');
    card.className = 'host-card';
    card.setAttribute('data-mac', escapeHtml(h.mac));
    card.innerHTML = `
      <div class="host-head">
        <span class="dot ${escapeHtml(h.state)}"></span>
        <strong>${escapeHtml(h.name || h.mac)}</strong>
        <span class="badge ${escapeHtml(h.state)}">${stateText(h.state)}</span>
      </div>
      <div class="host-meta"></div>
      <div class="host-actions">
        <button class="btn btn-primary" data-wake="${escapeHtml(h.mac)}">亮机</button>
        <button class="btn" data-shutdown="${escapeHtml(h.mac)}">关机</button>
        <button class="btn" data-stop="${escapeHtml(h.mac)}" title="让主机上的 WRS 服务整体退出（正常停止，不会自动重启）">⏹ 急停</button>
        <button class="btn" data-refresh="${escapeHtml(h.mac)}" title="主动探测这台主机（有回应=在线）">🔄 刷新</button>
        <button class="btn btn-danger" data-del="${escapeHtml(h.mac)}">删除</button>
        <span class="action-result"></span>
      </div>
      <form class="login-form" data-login="${escapeHtml(h.mac)}">
        <input class="login-user" placeholder="用户名" autocomplete="username">
        <input class="login-pass" type="password" placeholder="密码" autocomplete="current-password">
        <label class="remember" title="凭据保存在本浏览器本地，请勿在公用电脑使用">
          <input type="checkbox" class="login-remember" checked> 记住
        </label>
        <button class="btn btn-primary" type="submit">登录</button>
        <span class="login-result"></span>
      </form>
    `;
    hostsEl.appendChild(card);
  }
  for (const card of hostsEl.querySelectorAll('.host-card')) {
    const h = hosts.find(x => x.mac === card.getAttribute('data-mac'));
    updateHostCard(card, h);
    // 填充已保存的凭据（用户正在输入的内容由 restoreFormState 优先覆盖）
    const cred = loadCred(h.mac);
    if (cred) {
      const form = card.querySelector('[data-login]');
      form.querySelector('.login-user').value = cred.username || '';
      form.querySelector('.login-pass').value = cred.password || '';
    }
  }
  bindEvents();
  restoreFormState();
}

function bindEvents() {
  hostsEl.querySelectorAll('[data-wake]').forEach(btn => {
    btn.onclick = () => wakeHost(btn.getAttribute('data-wake'), btn);
  });
  hostsEl.querySelectorAll('[data-shutdown]').forEach(btn => {
    btn.onclick = () => shutdownHost(btn.getAttribute('data-shutdown'), btn);
  });
  hostsEl.querySelectorAll('[data-stop]').forEach(btn => {
    btn.onclick = () => stopHost(btn.getAttribute('data-stop'), btn);
  });
  hostsEl.querySelectorAll('[data-refresh]').forEach(btn => {
    btn.onclick = () => refreshHostProbe(btn.getAttribute('data-refresh'), btn);
  });
  hostsEl.querySelectorAll('[data-del]').forEach(btn => {
    btn.onclick = () => deleteHost(btn.getAttribute('data-del'), btn);
  });
  hostsEl.querySelectorAll('[data-login]').forEach(form => {
    form.onsubmit = ev => {
      ev.preventDefault();
      submitLogin(form.getAttribute('data-login'), form);
    };
  });
}

// ==================== 动作 ====================
async function wakeHost(mac, btn) {
  const result = btn.parentElement.querySelector('.action-result');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 亮机中…';
  result.textContent = '';
  try {
    await api(`/api/v1/hosts/${encodeURIComponent(mac)}/wake`, { method: 'POST', body: '{}' });
    btn.textContent = '亮机';
    result.textContent = '✅ 亮机命令已发送，等待主机上线…';
    await refreshHosts();
  } catch (e) {
    btn.textContent = '亮机';
    result.textContent = '❌ 亮机失败：' + e.message;
  } finally {
    btn.disabled = false;
  }
}

// ==================== 凭据持久化（按主机 MAC，存浏览器本地） ====================
const CRED_PREFIX = 'wrs_cred_';

function loadCred(mac) {
  try {
    const raw = localStorage.getItem(CRED_PREFIX + mac);
    return raw ? JSON.parse(raw) : null;
  } catch (_) { return null; }
}

function saveCred(mac, user, pass) {
  try {
    localStorage.setItem(CRED_PREFIX + mac, JSON.stringify({ username: user, password: pass }));
  } catch (_) { /* 存储不可用时静默降级 */ }
}

function clearCred(mac) {
  try {
    localStorage.removeItem(CRED_PREFIX + mac);
  } catch (_) { /* 忽略 */ }
}

async function submitLogin(mac, form) {
  const user = form.querySelector('.login-user').value.trim();
  const pass = form.querySelector('.login-pass').value;
  const remember = form.querySelector('.login-remember').checked;
  const result = form.querySelector('.login-result');
  if (!user) { result.textContent = '⚠️ 请输入用户名'; return; }
  if (!pass) { result.textContent = '⚠️ 请输入密码'; return; }
  result.textContent = '登录中…';
  try {
    const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/password`, {
      method: 'POST',
      body: JSON.stringify({ username: user, password: pass }),
    });
    if (remember) {
      saveCred(mac, user, pass);
    } else {
      clearCred(mac);
    }
    if (data.delivery === 'delivered') {
      result.textContent = `✅ 已发送登录凭据，主机应正在自动登录（${data.cmd_id}）`;
    } else if (data.delivery === 'queued') {
      result.textContent = `⏳ 主机离线，凭据已暂存，上线后自动登录（有效期至 ${data.expire_at || '-'}）`;
    } else {
      result.textContent = '⚠️ ' + JSON.stringify(data);
    }
  } catch (e) {
    result.textContent = '❌ ' + e.message;
  }
}

async function deleteHost(mac, btn) {
  const card = btn.closest('.host-card');
  const name = card.querySelector('.host-head strong').textContent;
  showModal({
    title: '删除主机',
    bodyHTML: `
      <p>确定删除 <strong>${escapeHtml(name)}</strong>（<code>${escapeHtml(mac)}</code>）？</p>
      <p class="muted">删除后该主机再次开机报备时会重新出现在列表；已签发的证书不受影响。</p>
    `,
    confirmText: '删除',
    danger: true,
    onConfirm: async () => {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> 删除中…';
      try {
        await api(`/api/v1/hosts/${encodeURIComponent(mac)}`, { method: 'DELETE' });
        showToast(`${name} 已删除`, 'ok');
        await refreshHosts();
      } catch (e) {
        btn.textContent = '删除';
        btn.disabled = false;
        showToast('删除失败：' + e.message, 'err');
      }
    },
  });
}

async function shutdownHost(mac, btn) {
  const card = btn.closest('.host-card');
  const name = card.querySelector('.host-head strong').textContent;
  showModal({
    title: '关闭主机',
    bodyHTML: `
      <p>目标主机：<strong>${escapeHtml(name)}</strong>（<code>${escapeHtml(mac)}</code>）</p>
      <label class="radio-row"><input type="radio" name="shutdown-mode" value="shutdown" checked> 关机</label>
      <label class="radio-row"><input type="radio" name="shutdown-mode" value="reboot"> 重启</label>
      <p class="muted">命令送达后主机立即执行；完成后点「刷新探测」确认结果。</p>
    `,
    confirmText: '执行',
    danger: true,
    onConfirm: async () => {
      const checked = modalBody.querySelector('input[name="shutdown-mode"]:checked');
      const mode = checked ? checked.value : 'shutdown';
      const result = btn.parentElement.querySelector('.action-result');
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> ' + (mode === 'reboot' ? '重启中…' : '关机中…');
      result.textContent = '';
      try {
        const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/shutdown`, {
          method: 'POST',
          body: JSON.stringify({ reboot: mode === 'reboot' }),
        });
        btn.textContent = '关机';
        result.textContent = '✅ ' + (data.msg || '命令已送达，点击「刷新探测」确认结果');
        showToast(`${name}：${mode === 'reboot' ? '重启' : '关机'}命令已送达`, 'ok');
      } catch (e) {
        btn.textContent = '关机';
        result.textContent = '❌ ' + e.message;
        showToast('关机失败：' + e.message, 'err');
      } finally {
        btn.disabled = false;
      }
    },
  });
}

async function stopHost(mac, btn) {
  const card = btn.closest('.host-card');
  const name = card.querySelector('.host-head strong').textContent;
  showModal({
    title: '急停主机服务',
    bodyHTML: `
      <p>将让 <strong>${escapeHtml(name)}</strong>（<code>${escapeHtml(mac)}</code>）上的 WRS 服务整体退出。</p>
      <p class="muted">正常停止，不会自动重启；主机将离线，自动登录不可用。<br>恢复：重启主机，或在主机本机启动服务。</p>
    `,
    confirmText: '急停',
    danger: true,
    onConfirm: async () => {
      const result = btn.parentElement.querySelector('.action-result');
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> 急停中…';
      result.textContent = '';
      try {
        const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/stop`, {
          method: 'POST',
          body: '{}',
        });
        btn.textContent = '⏹ 急停';
        result.textContent = '✅ ' + (data.msg || '服务已急停，主机将离线');
        showToast(`${name}：服务已急停`, 'ok');
        await refreshHosts();
      } catch (e) {
        btn.textContent = '⏹ 急停';
        result.textContent = '❌ ' + e.message;
        showToast('急停失败：' + e.message, 'err');
      } finally {
        btn.disabled = false;
      }
    },
  });
}

// 单机主动探测：只 ping 这一台主机（记忆 IP 优先，失败回退全量探测由 NAS 侧处理）
async function refreshHostProbe(mac, btn) {
  const result = btn.parentElement.querySelector('.action-result');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 探测中…';
  result.textContent = '';
  try {
    const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/refresh`, {
      method: 'POST',
      body: '{}',
    });
    btn.textContent = '🔄 刷新';
    result.textContent = data.state === 'online'
      ? `✅ 在线（${data.reachable_ip || '已连接'}）`
      : '💤 无回应，已标记离线';
    await refreshHosts();
  } catch (e) {
    btn.textContent = '🔄 刷新';
    result.textContent = '❌ ' + e.message;
  } finally {
    btn.disabled = false;
  }
}

// ==================== 登录/登出 ====================
loginForm.onsubmit = async ev => {
  ev.preventDefault();
  const user = document.getElementById('loginUser').value.trim();
  const pass = document.getElementById('loginPass').value;
  loginError.hidden = true;
  setAuth(user, pass);
  try {
    await api('/api/v1/hosts');
    showMain(user);
  } catch (e) {
    clearAuth();
    loginError.textContent = '登录失败：' + e.message;
    loginError.hidden = false;
  }
};

logoutBtn.onclick = () => {
  clearAuth();
  showLogin();
};

// ==================== 启动 ====================
(async function boot() {
  const auth = getAuth();
  if (!auth) { showLogin(); return; }
  try {
    await api('/api/v1/hosts');
    showMain(decodeAuthUser(auth));
  } catch (_) {
    showLogin();
  }
})();

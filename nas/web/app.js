'use strict';
window.addEventListener('wrs-unauthorized', showLogin);
// ==================== UI 元素 ====================
const loginCard = document.getElementById('loginCard');
const loginForm = document.getElementById('loginForm');
const loginError = document.getElementById('loginError');
const mainSection = document.getElementById('mainSection');
const hostsEl = document.getElementById('hosts');
const connState = document.getElementById('connState');
const userInfo = document.getElementById('userInfo');
const logoutBtn = document.getElementById('logoutBtn');
const nasVersion = document.getElementById('nasVersion');
const nasUpdateBtn = document.getElementById('nasUpdateBtn');
const nasUpdateStatus = document.getElementById('nasUpdateStatus');
let nasUpdateTimer;
let nasUpdating = false;

// NAS 版本（免认证）：显示在页头，Windows 管理工具「检查更新」以此为准。
async function loadVersion() {
  try {
    const resp = await fetch('/api/v1/version', { cache: 'no-store' });
    const data = await resp.json();
    if (data && data.version) nasVersion.textContent = data.version;
  } catch (_) {
    nasVersion.textContent = '';
  }
}
function showLogin() {
  closeModal();
  hostsEl.replaceChildren();
  formState = null;
  loginCard.hidden = false;
  mainSection.hidden = true;
  userInfo.textContent = '';
  logoutBtn.hidden = true;
  nasUpdateBtn.hidden = true;
  nasUpdateStatus.hidden = true;
  clearTimeout(nasUpdateTimer);
  nasUpdating = false;
  stopPolling();
}

function showMain(user) {
  loginCard.hidden = true;
  mainSection.hidden = false;
  userInfo.textContent = '已登录：' + user;
  logoutBtn.hidden = false;
  refreshNASUpdate();
  startPolling();
}

async function refreshNASUpdate() {
  clearTimeout(nasUpdateTimer);
  try {
    const { state } = await api('/api/v1/nas/update', { cache: 'no-store' });
    if (mainSection.hidden) return;
    nasUpdateBtn.hidden = state === 'disabled';
    nasUpdateBtn.disabled = state === 'running';
    const messages = {
      running: '正在拉取、构建或切换版本…',
      updated: 'NAS 已更新',
      up_to_date: 'NAS 已是最新版本',
      git_failed: 'Git 拉取失败，请检查仓库、分支和 WRS_UPDATE_PROXY',
      build_failed: '源码构建失败，请查看容器日志；Go 依赖下载使用 WRS_GOPROXY',
      start_failed: '新版本启动失败，已尝试恢复原版本',
      interrupted: '上次更新已中断',
    };
    nasUpdateStatus.textContent = messages[state] || '';
    nasUpdateStatus.hidden = !messages[state];
    if (nasUpdating && state === 'updated') {
      window.location.reload();
      return;
    }
    nasUpdating = state === 'running';
  } catch (_) {
    // The HTTPS listener is briefly unavailable during a version switch.
    if (nasUpdating) nasUpdateStatus.textContent = '等待 NAS 服务重新连接…';
  }
  if (nasUpdating && !mainSection.hidden) nasUpdateTimer = setTimeout(refreshNASUpdate, 3000);
}

nasUpdateBtn.onclick = () => showModal({
  title: '更新 NAS 服务',
  bodyHTML: '<p>从配置的源码分支拉取并重新构建。切换版本时网页会短暂断开，正在进行的远程桌面会话会结束。</p>',
  confirmText: '开始更新',
  danger: false,
  onConfirm: async () => {
    nasUpdateBtn.disabled = true;
    try {
      await api('/api/v1/nas/update', { method: 'POST', headers: { 'X-WRS-Update': '1' } });
      nasUpdating = true;
    } catch (e) {
      nasUpdateBtn.disabled = false;
      showToast(e.message, 'err');
    }
    await refreshNASUpdate();
  },
});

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

function showModal({ title, bodyHTML, confirmText = '确认', danger = true, confirmDisabled = false, onConfirm }) {
  modalTitle.textContent = title;
  modalBody.innerHTML = bodyHTML;
  modalConfirm.textContent = confirmText;
  modalConfirm.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  modalConfirm.disabled = !!confirmDisabled;
  modalOnConfirm = onConfirm;
  modalOverlay.hidden = false;
}

function closeModal() {
  modalOverlay.hidden = true;
  modalConfirm.disabled = false;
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
  refreshHosts();
  pollTimer = setInterval(refreshHosts, 2000);
}

function stopPolling() {
  clearInterval(pollTimer);
  pollTimer = null;
}

async function refreshHosts() {
  try {
    const data = await api('/api/v1/hosts');
    connState.textContent = '已连接';
    connState.className = 'badge ok';
    renderHosts((data.hosts || []).map(h => ({...h, desktop: !!data.desktop_hosts?.[h.mac]})));
  } catch (_) {
    connState.textContent = '连接失败';
    connState.className = 'badge err';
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
  card.querySelector('[data-desktop]').hidden = !h.desktop;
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
        <a class="btn" data-desktop hidden href="/desktop.html?mac=${encodeURIComponent(h.mac)}">远程桌面</a>
        <button class="btn btn-primary" data-wake="${escapeHtml(h.mac)}">亮机</button>
        <button class="btn" data-host-update>更新 Windows 客户端</button>
        <button class="btn" data-schedule="${escapeHtml(h.mac)}">定时任务</button>
        <button class="btn" data-hooks="${escapeHtml(h.mac)}">Hook 脚本</button>
        <button class="btn" data-shutdown="${escapeHtml(h.mac)}">关机</button>
        <button class="btn" data-stop="${escapeHtml(h.mac)}" title="让主机上的 WRS 服务整体退出（正常停止，不会自动重启）">⏹ 急停</button>
        <button class="btn" data-refresh="${escapeHtml(h.mac)}" title="主动探测这台主机（有回应=在线）">🔄 刷新</button>
        <button class="btn btn-danger" data-del="${escapeHtml(h.mac)}">删除</button>
        <span class="action-result"></span>
      </div>
      <div class="muted" data-update-status role="status"></div>
      <form class="login-form" data-login="${escapeHtml(h.mac)}">
        <input class="login-user" placeholder="用户名" autocomplete="username">
        <input class="login-pass" type="password" placeholder="密码" autocomplete="current-password">
        <label class="remember" title="凭据保存在本浏览器本地，请勿在公用电脑使用">
          <input type="checkbox" class="login-remember" checked> 记住
        </label>
        <label class="remember" title="登录成功后，在 NAS 加密保存此主机的账号和密码供定时任务使用">
          <input type="checkbox" class="save-hooks"> 授权 NAS 自动登录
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
  hostsEl.querySelectorAll('[data-host-update]').forEach(btn => {
    btn.onclick = () => hostUpdate(btn);
  });
  hostsEl.querySelectorAll('[data-schedule]').forEach(btn => {
    btn.onclick = () => editSchedules(btn.dataset.schedule);
  });
  hostsEl.querySelectorAll('[data-hooks]').forEach(btn => {
    btn.onclick = async () => {
      const url = `/api/v1/hosts/${encodeURIComponent(btn.dataset.hooks)}/hooks`;
      try {
        const { hooks, hook_status = {}, available = true, msg = '' } = await api(url);
        if (!hooks.length) return showToast('此主机尚未配置 Hook 脚本');
        const states = { idle: '未执行', running: '执行中', completed: '已完成',
                         failed: '执行失败', unavailable: '无法运行' };
        const choices = hooks.map((name, index) => {
          const status = hook_status[name];
          const label = states[status?.state] || '状态未知';
          const code = status?.exit_code == null ? '' : '（退出码 ' + status.exit_code + '）';
          const where = status?.session == null ? '' : '（会话 ' + status.session + '）';
          return '<label class="radio-row"><input type="radio" name="hook-choice" value="' +
            index + '"' + (index === 0 ? ' checked' : '') + (available ? '' : ' disabled') + '> ' +
            escapeHtml(name) + ' · ' + label + code + where +
            (status?.error ? ' · ' + escapeHtml(status.error) : '') + '</label>';
        });
        // Hook 跑在“已登录用户的桌面 + 提权令牌”里；没有登录用户时整组按钮灰掉并说明原因。
        const note = available ? '' :
          '<div class="muted" style="margin-bottom:8px">⚠ ' +
          escapeHtml(msg || '当前无法运行 Hook') + '</div>';
        showModal({
          title: 'Windows Hook',
          bodyHTML: note + choices.join(''),
          confirmText: '执行',
          confirmDisabled: !available,
          onConfirm: async () => {
            const name = hooks[modalBody.querySelector('input[name="hook-choice"]:checked').value];
            try {
              await api(url + '/run', {method: 'POST', body: JSON.stringify({name})});
              showToast(name + ' 已启动', 'ok');
            } catch (e) { showToast(e.message, 'err'); }
          },
        });
      } catch (e) { showToast(e.message, 'err'); }
    };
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
async function hostUpdate(btn) {
  const card = btn.closest('.host-card');
  const status = card.querySelector('[data-update-status]');
  const url = '/api/v1/hosts/' + encodeURIComponent(card.dataset.mac) + '/update';
  const labels = { idle: '可检查更新', running: '更新中…', updated: '更新成功',
    current: '已是最新发布版', failed: '上次更新失败', disabled: '尚未启用网页更新' };
  function display(data) {
    status.textContent = [data.version, labels[data.state], data.message].filter(Boolean).join(' · ');
  }
  async function monitor() {
    btn.disabled = true;
    try {
      for (let i = 0; i < 180 && card.isConnected && !mainSection.hidden; i++) {
        await new Promise(resolve => setTimeout(resolve, 3000));
        try {
          const data = await api(url, {cache: 'no-store'});
          display(data);
          if (data.state !== 'running') return;
        } catch (e) {
          status.textContent = '等待 Windows 服务重新连接…';
        }
      }
      status.textContent = '暂未取得最终结果，可再次点击查询。';
    } finally { btn.disabled = false; }
  }
  btn.disabled = true;
  try {
    const data = await api(url, {cache: 'no-store'});
    display(data);
    if (data.state === 'running') return await monitor();
    if (data.state === 'disabled') return;
    showModal({
      title: '更新 Windows 客户端',
      bodyHTML: '在 ' + escapeHtml(card.querySelector('strong').textContent) +
        ' 上安装最新正式发布版。Windows 服务会短暂重启，无需登录桌面。',
      confirmText: '开始更新', danger: false,
      onConfirm: async () => {
        btn.disabled = true;
        try {
          const result = await api(url, {method: 'POST', headers: {'X-WRS-Update': '1'}});
          display(result);
          if (result.state === 'running') await monitor();
        } catch (e) { status.textContent = e.message; }
        finally { btn.disabled = false; }
      },
    });
  } catch (e) { status.textContent = e.message; }
  finally { btn.disabled = false; }
}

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
      body: JSON.stringify({ username: user, password: pass, save_for_hooks: form.querySelector('.save-hooks').checked }),
    });
    form.querySelector('.save-hooks').checked = false;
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
      <p class="muted">删除会同时清除该 MAC 的公钥绑定和暂存密码。之后首次登记的主机可以绑定新公钥。</p>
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

function loginStateText(state) {
  return { logged_out: '未登录', awaiting_provider: '等待 Windows 读取凭据', login_failed: '上次登录失败', logging_in: '已读取凭据，等待登录结果', logged_in: '已登录' }[state] || '登录状态未知';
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
      ? `✅ 在线（${data.reachable_ip || '已连接'}） · ${loginStateText(data.login_state)}`
      : '💤 无回应，已标记离线';
    await refreshHosts();
  } catch (e) {
    btn.textContent = '🔄 刷新';
    result.textContent = '❌ ' + e.message;
  } finally {
    btn.disabled = false;
  }
}

// ==================== 定时任务 ====================

async function editSchedules(mac) {
  const base = '/api/v1/hosts/' + encodeURIComponent(mac);
  const url = base + '/schedules';
  const days = '日一二三四五六'.split('');
  try {
    const {tasks, ready} = await api(url);
    const rows = tasks.map(t => {
      const repeat = t.days === 127 ? '每天' : '周' + days.filter((_,i) => t.days & (1<<i)).join('、');
      const title = t.kind === 'wake' ? '开机' : t.kind === 'shutdown' ? '关机' : 'Hook · ' + t.name;
      return `<div class="task-row"><strong>${escapeHtml(title)}</strong> · ${repeat} ${escapeHtml(t.at)}
        <button class="btn" data-remove="${escapeHtml(t.id)}">删除</button>
        <div class="muted">${escapeHtml(t.last + ' ' + (t.result || '尚未执行'))}</div></div>`;
    }).join('');
    showModal({
      title: '定时任务 · 北京时间',
      bodyHTML: `<div class="schedule">
        ${rows || '<div>暂无定时任务</div>'}
        <label>任务类型<select id="taskKind">
          <option value="hook">执行 Hook</option>
          <option value="wake">开机</option>
          <option value="shutdown">关机</option>
        </select></label>
        <div id="hookFields">
          <label>Hook 名称<input id="taskName" list="hookOptions" placeholder="可手动输入完整脚本名"><datalist id="hookOptions"></datalist></label>
          <div class="muted">${ready ? '已保存自动登录凭据 <button class="btn" data-remove="credential">清除凭据</button>' :
          '未保存凭据。请在 Windows 未登录时勾选“授权 NAS 自动登录”并成功登录一次。已有会话可直接运行。'}</div>
        </div>
        <div id="wakeNote" class="muted" hidden>只唤醒主机，不自动登录。已在线时无需操作。</div>
        <label>执行时间<input id="taskTime" type="time" value="08:00"></label>
        <div id="taskDays">每周 ${days.map((d,i)=>`<label><input type="checkbox" value="${1<<i}" checked>${d}</label>`).join(' ')}</div>
        <div id="shutdownNote" hidden>
          关机会强制关闭应用，未保存的内容可能丢失。主机离线时跳过。
          <label><input type="checkbox" id="acceptShutdown"> 确认定时关机</label>
        </div>
        </div>`,
      danger: false, confirmText: '添加任务',
      onConfirm: async () => {
        const kind = modalBody.querySelector('#taskKind').value;
        const name = kind === 'hook' ? modalBody.querySelector('#taskName').value.trim() : '';
        const at = modalBody.querySelector('#taskTime').value;
        const days = [...modalBody.querySelectorAll('#taskDays input:checked')].reduce((v,el)=>v|Number(el.value),0);
        try {
          await api(url, {method:'POST', body: JSON.stringify({kind,name,at,days})});
          showToast('定时任务已添加','ok');
          editSchedules(mac);
        } catch (e) { showToast(e.message,'err'); }
      }
    });
    const kind = modalBody.querySelector('#taskKind');
    const consent = modalBody.querySelector('#acceptShutdown');
    function updateFields() {
      const shutdown = kind.value === 'shutdown';
      modalBody.querySelector('#hookFields').hidden = kind.value !== 'hook';
      modalBody.querySelector('#wakeNote').hidden = kind.value !== 'wake';
      modalBody.querySelector('#shutdownNote').hidden = !shutdown;
      modalConfirm.className = shutdown ? 'btn btn-danger' : 'btn btn-primary';
      modalConfirm.disabled = (shutdown && !consent.checked) ||
        (kind.value === 'hook' && !modalBody.querySelector('#taskName').value.trim()) ||
        !modalBody.querySelector('#taskTime').value || !modalBody.querySelector('#taskDays input:checked');
    }
    modalBody.querySelector('.schedule').oninput = updateFields;
    updateFields();
    modalBody.querySelectorAll('[data-remove]').forEach(btn => {
      btn.onclick = async () => {
        if (!confirm(btn.dataset.remove === 'credential' ? '清除此主机在 NAS 保存的自动登录凭据？' : '删除这条定时任务？')) return;
        try {
          await api(url + '/' + btn.dataset.remove, {method:'DELETE'});
          editSchedules(mac);
        } catch(e) { showToast(e.message,'err'); }
      };
    });
    const options = modalBody.querySelector('#hookOptions');
    const {hooks} = await api(base + '/hooks').catch(()=>({hooks:[]}));
    for (const name of hooks || []) options.append(new Option(name,name));
  } catch(e) { showToast(e.message,'err'); }
}

loginForm.onsubmit = async ev => {
  ev.preventDefault();
  const username = document.getElementById('loginUser').value.trim();
  const password = document.getElementById('loginPass').value;
  const remember = document.getElementById('rememberDevice').checked;
  loginError.hidden = true;
  try {
    await api('/api/v1/session', {method:'POST',body:JSON.stringify({username,password,remember})});
    loginForm.reset();
    showMain(username);
  } catch(e) {
    loginError.textContent = '登录失败：' + e.message;
    loginError.hidden = false;
  }
};

logoutBtn.onclick = async () => {
  try {
    await api('/api/v1/session', {method:'DELETE'});
    location.replace('/');
  } catch(e) { showToast(e.message,'err'); }
};

(async function boot() {
  loadVersion();
  try {
    const {user} = await api('/api/v1/hosts', {cache:'no-store'});
    showMain(user);
  } catch (_) { showLogin(); }
})();

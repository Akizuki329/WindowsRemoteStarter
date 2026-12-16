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

function showModal({ title, bodyHTML, confirmText = '确认', danger = true, confirmDisabled = false, keepOpen = false, onConfirm }) {
  modalTitle.textContent = title;
  modalBody.innerHTML = bodyHTML;
  modalConfirm.textContent = confirmText;
  modalConfirm.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  modalConfirm.disabled = !!confirmDisabled;
  modalCancel.textContent = '取消';
  modalCancel.onclick = closeModal;
  modalOnConfirm = () => {
    if (!keepOpen) closeModal();
    onConfirm?.();
  };
  modalOverlay.hidden = false;
}

function closeModal() {
  modalOverlay.hidden = true;
  modalBody.querySelector('#hostLogin')?.remove();
  modalConfirm.disabled = false;
  modalOnConfirm = null;
}

modalOverlay.onclick = ev => { if (ev.target === modalOverlay) closeModal(); };
modalConfirm.onclick = () => {
  modalOnConfirm?.();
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
    renderHosts((data.hosts || []).map(h => ({...h, desktop: !!data.desktop_hosts?.[h.mac], ready: !!data.credential_hosts?.[h.mac]})));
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

document.addEventListener('click', ev => {
  for (const menu of hostsEl.querySelectorAll('details[open]')) {
    if (!menu.querySelector('summary').contains(ev.target)) menu.open = false;
  }
});
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape') hostsEl.querySelectorAll('details[open]').forEach(menu => menu.open = false);
});

function updateHostCard(card, h) {
  if (!h) return;
  card.querySelector('[data-desktop]').hidden = !h.desktop;
  const credential = card.querySelector('[data-credential]');
  credential.dataset.ready = String(h.ready);
  credential.textContent = h.ready ? '清除登录凭据' : '登录并保存凭据';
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
        <details class="host-menu">
          <summary class="btn">更多 ▾</summary>
          <div>
            <a class="btn" data-desktop hidden target="_blank" rel="noopener noreferrer" href="/desktop.html?mac=${encodeURIComponent(h.mac)}">远程桌面 ↗</a>
            <button class="btn" data-schedule="${escapeHtml(h.mac)}">定时任务</button>
            <button class="btn" data-hooks="${escapeHtml(h.mac)}">Hook 脚本</button>
            <button class="btn" data-host-update>更新 Windows 客户端</button>
            <button class="btn" data-stop="${escapeHtml(h.mac)}">急停</button>
            <button class="btn" data-del="${escapeHtml(h.mac)}">删除主机</button>
          </div>
        </details>
      </div>
      <div class="host-meta"></div>
      <div class="host-actions">
        <button class="btn btn-primary" data-wake="${escapeHtml(h.mac)}">亮机</button>
        <button class="btn" data-login>登录</button>
        <button class="btn btn-danger" data-shutdown="${escapeHtml(h.mac)}">关机</button>
        <button class="btn" data-refresh="${escapeHtml(h.mac)}">刷新</button>
        <button class="btn" data-credential></button>
      </div>
      <div class="action-result" role="status"></div>
      <div class="muted" data-update-status role="status"></div>
    `;
    hostsEl.appendChild(card);
  }
  for (const card of hostsEl.querySelectorAll('.host-card')) {
    const h = hosts.find(x => x.mac === card.getAttribute('data-mac'));
    updateHostCard(card, h);
  }
  bindEvents();
}

function bindLogin(card) {
  const mac = card.dataset.mac;
  const name = card.querySelector('strong').textContent;
  const credential = card.querySelector('[data-credential]');
  card.querySelector('[data-login]').onclick = () => {
    if (credential.dataset.ready === 'true') return submitLogin(card, {use_saved: true});
    openLogin(card, false);
  };
  credential.onclick = () => {
    if (credential.dataset.ready !== 'true') return openLogin(card, true);
    showModal({
      title: '清除登录凭据',
      bodyHTML: `<p>清除 ${escapeHtml(name)} 在 NAS 和本浏览器保存的凭据？定时 Hook 将无法自动登录。</p>`,
      confirmText: '清除',
      onConfirm: async () => {
        try {
          await api('/api/v1/hosts/' + encodeURIComponent(mac) + '/schedules/credential', {method:'DELETE'});
          card.loginRequest = null;
          card.querySelector('[data-login]').disabled = false;
          clearCred(mac);
          card.querySelector('.action-result').textContent = '登录凭据已清除';
          await refreshHosts();
        } catch (e) { showToast(e.message, 'err'); }
      },
    });
  };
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
  hostsEl.querySelectorAll('.host-card').forEach(bindLogin);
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
  const result = btn.closest('.host-card').querySelector('.action-result');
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

// ==================== 兼容旧版浏览器凭据，新凭据只在 NAS 确认登录后保存 ====================
const CRED_PREFIX = 'wrs_cred_';

function loadCred(mac) {
  try {
    const raw = localStorage.getItem(CRED_PREFIX + mac);
    return raw ? JSON.parse(raw) : null;
  } catch (_) { return null; }
}

function clearCred(mac) {
  try {
    localStorage.removeItem(CRED_PREFIX + mac);
  } catch (_) { /* 忽略 */ }
}

function openLogin(card, save) {
  const mac = card.dataset.mac;
  const action = save ? '登录并保存凭据' : '登录';
  showModal({
    title: action + ' · ' + card.querySelector('strong').textContent,
    bodyHTML: `<form id="hostLogin">
      <label>用户名<input required autocomplete="username" name="username"></label>
      <label>密码<input required type="password" autocomplete="current-password" name="password"></label>
      <button type="submit" hidden></button>
      <div class="muted">${save ? '请先注销 Windows。确认登录成功后，NAS 将加密保存凭据供定时 Hook 自动登录。' : '仅本次登录，不更改 NAS 保存的凭据。'}</div>
    </form>`,
    danger: false, confirmText: action,
    onConfirm: () => {
      const username = form.elements.username.value.trim();
      const password = form.elements.password.value;
      form.reset();
      submitLogin(card, {username, password, save_for_hooks: save});
    },
  });
  const form = modalBody.querySelector('form');
  const cred = loadCred(mac);
  form.elements.username.value = cred?.username || '';
  form.elements.password.value = cred?.password || '';
  form.oninput = () => {
    modalConfirm.disabled = !form.elements.username.value.trim() || !form.elements.password.value;
  };
  form.oninput();
  form.onsubmit = ev => { ev.preventDefault(); modalConfirm.click(); };
  form.elements.username.focus();
}

async function submitLogin(card, body) {
  const mac = card.dataset.mac;
  const base = '/api/v1/hosts/' + encodeURIComponent(mac);
  const result = card.querySelector('.action-result');
  const request = Symbol();
  card.loginRequest = request;
  const login = card.querySelector('[data-login]');
  login.disabled = true;
  result.textContent = '正在检查 Windows 登录状态…';
  try {
    const data = await api(base + '/password', {method:'POST', body: JSON.stringify(body)});
    if (card.loginRequest !== request) return;
    body = null;
    result.textContent = '已发送凭据，等待 Windows 确认登录…';
    const messages = {
      logged_in: 'Windows 登录成功',
      saved: '登录成功，NAS 已保存凭据',
      login_failed: 'Windows 登录失败，未保存凭据',
      invalidated: 'Windows 登录失败，已清除失效凭据。请重新登录并保存凭据。',
      invalidate_failed: 'Windows 登录失败，已停用凭据，但清除结果未能写入磁盘。',
      login_unconfirmed: '未能确认 Windows 登录结果，凭据状态未更改',
      save_failed: '登录成功，NAS 保存凭据失败',
      superseded: '已取消跟踪本次登录',
      not_found: '无法查询登录结果，请检查凭据状态',
    };
    while (card.isConnected && card.loginRequest === request) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      if (!card.isConnected || card.loginRequest !== request) return;
      const {result: state} = await api(base + '/status?cmd_id=' + encodeURIComponent(data.cmd_id));
      if (card.loginRequest !== request) return;
      if (messages[state]) {
        result.textContent = messages[state];
        if (['saved', 'invalidated', 'invalidate_failed'].includes(state)) clearCred(mac);
        await refreshHosts();
        return;
      }
    }
  } catch (e) {
    if (card.loginRequest === request) {
      result.textContent = e.message;
      await refreshHosts();
    }
  } finally {
    if (card.loginRequest === request) login.disabled = false;
  }
}

async function deleteHost(mac, btn) {
  const card = btn.closest('.host-card');
  const name = card.querySelector('.host-head strong').textContent;
  showModal({
    title: '删除主机',
    bodyHTML: `
      <p>确定删除 <strong>${escapeHtml(name)}</strong>（<code>${escapeHtml(mac)}</code>）？</p>
      <p class="muted">删除会同时清除该 MAC 的公钥绑定、登录凭据和定时任务。之后首次登记的主机可以绑定新公钥。</p>
    `,
    confirmText: '删除',
    danger: true,
    onConfirm: async () => {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> 删除中…';
      try {
        await api(`/api/v1/hosts/${encodeURIComponent(mac)}`, { method: 'DELETE' });
        clearCred(mac);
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
      const result = btn.closest('.host-card').querySelector('.action-result');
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
      const result = btn.closest('.host-card').querySelector('.action-result');
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> 急停中…';
      result.textContent = '';
      try {
        const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/stop`, {
          method: 'POST',
          body: '{}',
        });
        btn.textContent = '急停';
        result.textContent = '✅ ' + (data.msg || '服务已急停，主机将离线');
        showToast(`${name}：服务已急停`, 'ok');
        await refreshHosts();
      } catch (e) {
        btn.textContent = '急停';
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
  const result = btn.closest('.host-card').querySelector('.action-result');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 探测中…';
  result.textContent = '';
  try {
    const data = await api(`/api/v1/hosts/${encodeURIComponent(mac)}/refresh`, {
      method: 'POST',
      body: '{}',
    });
    btn.textContent = '刷新';
    result.textContent = data.state === 'online'
      ? `✅ 在线（${data.reachable_ip || '已连接'}） · ${loginStateText(data.login_state)}`
      : '💤 无回应，已标记离线';
    await refreshHosts();
  } catch (e) {
    btn.textContent = '刷新';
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
    const data = await api(url);
    showList(data);
  } catch(e) { showToast(e.message,'err'); }

  function showList({tasks, ready, online, notice}) {
    const rows = tasks.map(t => {
      const repeat = t.days === 127 ? '每天' : '周' + days.filter((_,i) => t.days & (1<<i)).join('、');
      const title = t.kind === 'wake' ? '开机' : t.kind === 'shutdown' ? '关机' : 'Hook · ' + t.name;
      return `<div class="task-row">
        <label><input type="checkbox" ${t.paused ? '' : 'checked'}><strong>${escapeHtml(title)}</strong></label>
        <div>${repeat} ${escapeHtml(t.at)} · <span>${t.paused ? '已暂停' : '已启用'}</span></div>
        <div class="muted">${escapeHtml(t.last + ' ' + (t.result || '尚未执行'))}</div>
        <div><button class="btn" data-edit>编辑</button> <button class="btn" data-remove>删除</button></div>
      </div>`;
    }).join('');
    const hint = online ? '勾选后按计划执行，取消勾选即暂停。' : notice;
    showModal({
      title: '定时任务 · 北京时间',
      bodyHTML: `<div class="schedule"><div class="muted">${escapeHtml(hint)}</div>${rows || '暂无定时任务'}</div>`,
      danger: false, confirmText: '添加任务', confirmDisabled: !online,
      onConfirm: () => showEditor(null, ready),
    });
    modalCancel.textContent = '关闭';
    modalBody.querySelectorAll('.task-row').forEach((row, i) => {
      if (!online) {
        row.querySelectorAll('button,input').forEach(el => el.disabled = true);
        return;
      }
      const task = tasks[i];
      const item = url + '/' + encodeURIComponent(task.id);
      const check = row.querySelector('input');
      check.onchange = async () => {
        const paused = !check.checked;
        row.querySelectorAll('button,input').forEach(el => el.disabled = true);
        try {
          await api(item, {method:'PATCH', body:JSON.stringify({paused})});
          task.paused = paused;
          row.querySelector('span').textContent = paused ? '已暂停' : '已启用';
        } catch(e) {
          check.checked = !task.paused;
          showToast(e.message,'err');
        } finally {
          row.querySelectorAll('button,input').forEach(el => el.disabled = false);
        }
      };
      row.querySelector('[data-edit]').onclick = () => showEditor(task, ready);
      row.querySelector('[data-remove]').onclick = async () => {
        if (!confirm('删除这条定时任务？')) return;
        try {
          const data = await api(item, {method:'DELETE'});
          if (row.isConnected && !modalOverlay.hidden) showList(data);
        } catch(e) { showToast(e.message,'err'); }
      };
    });
  }

  function showEditor(task, ready) {
    showModal({
      title: (task ? '编辑' : '添加') + '定时任务 · 北京时间',
      bodyHTML: `<div class="schedule">
        <label>任务类型<select id="taskKind">
          <option value="hook">执行 Hook</option>
          <option value="wake">开机</option>
          <option value="shutdown">关机</option>
        </select></label>
        <div id="hookFields">
          <label>Hook 脚本<select id="taskName" disabled></select></label>
          <div id="hookNotice" class="muted" role="status"></div>
          <button id="reloadHooks" class="btn" type="button">刷新脚本列表</button>
          <div class="muted">${ready ? '已保存自动登录凭据' :
          '未保存凭据。可在主机卡片点击“登录并保存凭据”。已有会话可直接运行。'}</div>
        </div>
        <div id="wakeNote" class="muted" hidden>只唤醒主机，不自动登录。已在线时无需操作。</div>
        <label>执行时间<input id="taskTime" type="time" value="08:00"></label>
        <div id="taskDays">每周 ${days.map((d,i)=>`<label><input type="checkbox" value="${1<<i}" checked>${d}</label>`).join(' ')}</div>
        <div id="shutdownNote" hidden>
          关机会强制关闭应用，未保存的内容可能丢失。主机离线时跳过。
          <label><input type="checkbox" id="acceptShutdown"> 确认定时关机</label>
        </div>
        </div>`,
      danger: false, confirmText: task ? '保存修改' : '添加任务',
      keepOpen: true,
      onConfirm: async () => {
        const kind = modalBody.querySelector('#taskKind').value;
        const name = kind === 'hook' ? scripts.value : '';
        const at = modalBody.querySelector('#taskTime').value;
        const days = [...modalBody.querySelectorAll('#taskDays input:checked')].reduce((v,el)=>v|Number(el.value),0);
        modalConfirm.disabled = true;
        editor.inert = true;
        try {
          const data = await api(task ? url + '/' + encodeURIComponent(task.id) : url, {
            method: task ? 'PUT' : 'POST', body: JSON.stringify({kind,name,at,days}),
          });
          showToast(task ? '定时任务已修改' : '定时任务已添加','ok');
          if (consent.isConnected && !modalOverlay.hidden) showList(data);
        } catch (e) {
          showToast(e.message,'err');
          editor.inert = false;
          if (consent.isConnected && !modalOverlay.hidden) updateFields();
        }
      }
    });
    modalCancel.textContent = '返回';
    modalCancel.onclick = () => { closeModal(); editSchedules(mac); };
    const kind = modalBody.querySelector('#taskKind');
    const consent = modalBody.querySelector('#acceptShutdown');
    const editor = modalBody.querySelector('.schedule');
    const scripts = editor.querySelector('#taskName');
    const notice = editor.querySelector('#hookNotice');
    const reload = editor.querySelector('#reloadHooks');
    let online = true;
    let retry;
    async function loadHooks() {
      clearTimeout(retry);
      if (!editor.isConnected || modalOverlay.hidden || kind.value !== 'hook' || reload.disabled) return;
      const previous = scripts.value || task?.name;
      reload.disabled = scripts.disabled = true;
      scripts.replaceChildren(new Option('正在获取脚本…', ''));
      notice.textContent = '';
      updateFields();
      try {
        const data = await api(url + '?hooks=1', {cache:'no-store'});
        if (!editor.isConnected || modalOverlay.hidden) return;
        online = data.online;
        const hooks = data.hooks || [];
        scripts.replaceChildren(new Option(hooks.length ? '请选择脚本' : '暂无可选脚本', ''));
        for (const name of hooks) scripts.append(new Option(name, name));
        scripts.disabled = !hooks.length;
        notice.textContent = data.notice || '';
        if (previous && hooks.includes(previous)) scripts.value = previous;
        else if (previous && hooks.length) notice.textContent = '原脚本已不在主机列表中，请重新选择。';
        else if (hooks.length === 1 && !previous) scripts.value = hooks[0];
        if (data.waiting) retry = setTimeout(loadHooks, 5000);
      } catch (e) {
        scripts.replaceChildren(new Option('加载失败', ''));
        notice.textContent = e.message;
      } finally {
        reload.disabled = false;
        if (editor.isConnected && !modalOverlay.hidden) updateFields();
      }
    }
    if (task) {
      kind.value = task.kind;
      modalBody.querySelector('#taskTime').value = task.at;
      for (const day of modalBody.querySelectorAll('#taskDays input')) day.checked = !!(task.days & Number(day.value));
    }
    function updateFields() {
      const shutdown = kind.value === 'shutdown';
      modalBody.querySelector('#hookFields').hidden = kind.value !== 'hook';
      modalBody.querySelector('#wakeNote').hidden = kind.value !== 'wake';
      modalBody.querySelector('#shutdownNote').hidden = !shutdown;
      modalConfirm.className = shutdown ? 'btn btn-danger' : 'btn btn-primary';
      modalConfirm.disabled = !online || editor.inert || (shutdown && !consent.checked) ||
        (kind.value === 'hook' && !scripts.value) ||
        !modalBody.querySelector('#taskTime').value || !modalBody.querySelector('#taskDays input:checked');
    }
    editor.oninput = updateFields;
    reload.onclick = loadHooks;
    kind.onchange = loadHooks;
    updateFields();
    loadHooks();
  }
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

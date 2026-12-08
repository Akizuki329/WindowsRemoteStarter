'use strict';

const el = id => document.getElementById(id);
const mac = new URLSearchParams(location.search).get('mac');
const messages = {
  preparing: '正在检查远程桌面', waking: '已发送唤醒请求，等待 Windows 启动',
  ready: '可以登录', connecting: '正在登录，等待首帧', active: '已连接', closed: '已断开',
  rdp_not_reported: '主机尚未报备可用的 RDP 地址和证书。请确认 Windows 已启用远程桌面，且 WRS 主机服务已更新。',
  wake_failed: '唤醒失败', wake_timeout: '唤醒超时', rdp_unreachable: '远程桌面不可达，请检查 RDP 和防火墙',
  gateway_unavailable: '桌面网关连接中断，请检查 guacd', rdp_auth_failed: 'Windows 工作账号认证失败',
  rdp_identity_mismatch: 'RDP 证书不匹配，请检查 Windows RDP 证书并等待主机重新报备',
  rdp_connection_failed: 'Windows 桌面连接失败，请确认 RDP、账号和证书配置',
  identity_changed: '主机绑定已变化', expired: '本次连接已过期',
};
let sessionPath, client, readyTimer, remoteText = '', finished = false;
const viewport = el('viewport');
el('host').textContent = mac || '';
window.addEventListener('wrs-unauthorized', () => location.replace('/'));

function end(message) {
  if (finished) return;
  finished = true;
  clearTimeout(readyTimer);
  el('state').textContent = message;
  for (const id of ['credentials','disconnect','scaleControl','clipboard']) el(id).hidden = true;
  el('password').value = el('localText').value = remoteText = '';
  el('retry').hidden = false;
  client?.disconnect();
  viewport.replaceChildren();
}

function release() {
  if (sessionPath) fetch(sessionPath, {method:'DELETE', keepalive:true,
    headers:{Authorization:'Basic ' + getAuth()}}).catch(() => {});
}
el('disconnect').onclick = () => { release(); end('已取消连接'); };
el('retry').onclick = () => location.reload();
window.addEventListener('pagehide', () => { release(); end('已离开桌面'); });

async function poll() {
  while (!finished) {
    const state = await api(sessionPath);
    if (finished) return;
    if (state.state === 'failed' || state.state === 'closed') {
      end(messages[state.error || state.state] || '连接结束'); return;
    }
    el('state').textContent = messages[state.state];
    if (state.state === 'waking') {
      const seconds = Math.max(0, Math.ceil((Date.parse(state.deadline) - Date.now()) / 1000));
      el('state').textContent += '（剩余 ' + seconds + ' 秒）';
    }
    if (state.state === 'ready') {
      el('credentials').hidden = false;
      readyTimer = setTimeout(() => end(messages.expired), Math.max(0, Date.parse(state.deadline) - Date.now()));
      return;
    }
    if (state.state === 'active') return;
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
}

function attachDisplay() {
  const display = client.getDisplay();
  const surface = display.getElement();
  const sink = new Guacamole.InputSink();
  viewport.append(surface, sink.getElement());
  function resize() {
    if (!display.getWidth() || !display.getHeight()) return;
    display.scale(el('scale').value === 'original' ? 1 :
      Math.min(viewport.clientWidth / display.getWidth(), viewport.clientHeight / display.getHeight(), 1));
  }
  display.onresize = resize;
  window.addEventListener('resize', resize);
  el('scale').onchange = resize;
  const keyboard = new Guacamole.Keyboard(sink.getElement());
  keyboard.onkeydown = key => { client.sendKeyEvent(1, key); return false; };
  keyboard.onkeyup = key => client.sendKeyEvent(0, key);
  sink.getElement().onblur = () => keyboard.reset();
  const mouse = new Guacamole.Mouse(surface);
  mouse.onEach(['mousedown','mousemove','mouseup'], e => {
    if (e.state.left || e.state.right) sink.focus();
    client.sendMouseState(e.state, true);
  });
  client.onstatechange = state => {
    if (state === Guacamole.Client.State.CONNECTED && !finished) {
      el('state').textContent = messages.active;
      el('scaleControl').hidden = el('clipboard').hidden = false;
      el('disconnect').textContent = '断开';
      sink.focus();
    }
    if (state === Guacamole.Client.State.DISCONNECTED && !finished) {
      // The server retains the terminal reason briefly after closing the socket.
      setTimeout(async () => {
        try { const s = await api(sessionPath); end(messages[s.error] || '桌面连接已断开'); }
        catch (e) { end(e.message); }
      }, 250);
    }
  };
  client.onclipboard = (stream, type) => {
    if (type !== 'text/plain') { stream.sendAck('Text only', 0x100); return; }
    let text = '', oversized = false;
    const decoder = new TextDecoder();
    const reader = new Guacamole.ArrayBufferReader(stream);
    reader.ondata = bytes => {
      const chunk = decoder.decode(bytes, {stream:true});
      if (oversized || text.length + chunk.length > 262144) {
        oversized = true; text = ''; stream.sendAck('Clipboard too large', 0x31D); return;
      }
      text += chunk; stream.sendAck('OK', 0);
    };
    reader.onend = () => {
      if (finished || oversized) return;
      remoteText = text + decoder.decode(); el('copyText').disabled = false;
    };
  };
}

el('sendText').onclick = () => {
  const writer = new Guacamole.ArrayBufferWriter(client.createClipboardStream('text/plain'));
  writer.sendData(new TextEncoder().encode(el('localText').value));
  writer.sendEnd();
  el('localText').value = ''; el('clipStatus').textContent = '已发送，可在 Windows 中粘贴';
};
el('copyText').onclick = async () => {
  try { await navigator.clipboard.writeText(remoteText); el('clipStatus').textContent = '已复制到本地'; }
  catch (_) { el('clipStatus').textContent = '浏览器未允许写入本地剪贴板'; }
};

el('credentials').onsubmit = async e => {
  e.preventDefault();
  clearTimeout(readyTimer);
  el('credentials').hidden = true;
  let username = el('account').value.trim(), domain = '';
  const separator = username.indexOf('\\');
  if (separator >= 0) {
    domain = username.slice(0, separator); username = username.slice(separator + 1);
  }
  const body = JSON.stringify({username, domain, password:el('password').value, resolution:el('resolution').value});
  el('password').value = '';
  try {
    await api(sessionPath + '/connect', {method:'POST',body});
    if (finished) return;
    el('state').textContent = messages.connecting;
    const tunnel = new Guacamole.WebSocketTunnel('wss://' + location.host + sessionPath + '/tunnel');
    client = new Guacamole.Client(tunnel);
    tunnel.onstatechange = state => {
      if (state === Guacamole.Tunnel.State.CLOSED) client.disconnect();
    };
    attachDisplay(); client.connect('');
  } catch (err) { release(); end(err.message); }
};

(async () => {
  if (!getAuth()) { location.replace('/'); return; }
  try {
    const session = await api('/api/v1/hosts/' + encodeURIComponent(mac) + '/desktop/sessions',
      {method:'POST', body:JSON.stringify({key:crypto.randomUUID()})});
    sessionPath = '/api/v1/desktop/sessions/' + session.id;
    if (finished) { release(); return; }
    await poll();
  } catch (err) { end(err.message); }
})();

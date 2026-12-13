'use strict';
try { sessionStorage.removeItem('wrs_auth'); } catch (_) {}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  headers['X-WRS'] = '1';
  if (options.body !== undefined && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(path, Object.assign({}, options, { headers }));
  let data = null;
  try { data = await resp.json(); } catch (_) { /* 无 JSON 响应体 */ }
  if (resp.status === 401) {
    if (path === '/api/v1/session') throw new Error(data?.msg || '认证失败');
    window.dispatchEvent(new Event("wrs-unauthorized"));
    throw new Error('需要登录');
  }
  if (!resp.ok) {
    throw new Error((data && data.msg) || ('HTTP ' + resp.status));
  }
  return data;
}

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
    window.dispatchEvent(new Event("wrs-unauthorized"));
    throw new Error('需要登录');
  }
  if (!resp.ok) {
    throw new Error((data && data.msg) || ('HTTP ' + resp.status));
  }
  return data;
}

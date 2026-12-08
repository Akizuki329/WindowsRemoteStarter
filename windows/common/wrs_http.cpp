#include "wrs_http.h"

#include "wrs_json.h"
#include "wrs_config.h"
#include "wrs_protocol.h"
#include "wrs_util.h"
#include "wrs_version.h"

#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

namespace wrs::http {

namespace {

std::string TrimSlash(const std::string& s) {
    std::string t = Trim(s);
    while (!t.empty() && t.back() == '/') t.pop_back();
    return t;
}

std::vector<BYTE> HexToBytes(const std::string& hex) {
    std::vector<BYTE> out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back((BYTE)((hi << 4) | lo));
    }
    return out;
}

// Older WRS host certificates could carry IP/DNS SANs supplied in a CSR.
// A host certificate must never bootstrap the NAS controller identity.
bool IsNasServerCertificate(HINTERNET request) {
    PCCERT_CONTEXT cert = nullptr;
    DWORD bytes = sizeof(cert);
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &bytes)) return false;
    wchar_t cn[18]{};
    DWORD length = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0,
                                      const_cast<char*>(szOID_COMMON_NAME), nullptr, 0);
    if (length == 18)
        CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(szOID_COMMON_NAME), cn, 18);
    CertFreeCertificateContext(cert);
    if (length == 0) return false;
    if (length != 18) return true;
    for (int i = 0; i < 17; ++i)
        if ((i % 3 == 2) ? cn[i] != L':' : !iswxdigit(cn[i])) return true;
    return false;
}

std::wstring ToWide(const std::string& s) { return Utf8ToWide(s); }

// Human-readable text for the WinHTTP errors users actually hit.
std::string WinHttpErrorText(DWORD e) {
    switch (e) {
    case ERROR_WINHTTP_NAME_NOT_RESOLVED:   return "域名解析失败";
    case ERROR_WINHTTP_CANNOT_CONNECT:      return "无法连接服务器";
    case ERROR_WINHTTP_TIMEOUT:             return "连接超时";
    case ERROR_WINHTTP_SECURE_FAILURE:      return "TLS 证书校验失败";
    case ERROR_WINHTTP_CONNECTION_ERROR:    return "连接被重置";
    default:                                return "错误 " + std::to_string(e);
    }
}

struct InetHandle {
    HINTERNET h = nullptr;
    InetHandle() = default;
    InetHandle(const InetHandle&) = delete;
    InetHandle& operator=(const InetHandle&) = delete;
    ~InetHandle() { reset(nullptr); }
    void reset(HINTERNET v) { if (h) WinHttpCloseHandle(h); h = v; }
    explicit operator bool() const { return h != nullptr; }
};

// Opens a GET to a public HTTPS URL and receives the response headers. System proxy
// (auto-detect), system root store, WinHTTP's default redirect policy (HTTPS->HTTPS
// only, which GitHub asset downloads rely on).
bool OpenPublicGet(const std::string& url, int timeoutMs, const wchar_t* extraHeaders,
                   InetHandle& session, InetHandle& conn, InetHandle& req,
                   long& status, std::string& err) {
    std::wstring fullUrl = ToWide(Trim(url));
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, urlPath[2048] = {}, extra[2048] = {};
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = urlPath; uc.dwUrlPathLength = _countof(urlPath);
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = _countof(extra);
    if (!WinHttpCrackUrl(fullUrl.c_str(), (DWORD)fullUrl.size(), 0, &uc)) {
        err = "URL 解析失败: " + url;
        return false;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) { err = "下载地址必须使用 HTTPS"; return false; }
    std::wstring hostW(host, uc.dwHostNameLength);
    std::wstring pathW = uc.dwUrlPathLength ? std::wstring(urlPath, uc.dwUrlPathLength) : L"/";
    pathW.append(extra, uc.dwExtraInfoLength);

    std::wstring agent = L"WRS/" + ToWide(version::Full());
    session.reset(WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) { err = "WinHttpOpen 失败"; return false; }
    WinHttpSetTimeouts(session.h, 10000, 10000, timeoutMs, timeoutMs);

    conn.reset(WinHttpConnect(session.h, hostW.c_str(), uc.nPort, 0));
    if (!conn) { err = "WinHttpConnect 失败 (" + WideToUtf8(hostW) + ")"; return false; }
    req.reset(WinHttpOpenRequest(conn.h, L"GET", pathW.c_str(), nullptr, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!req) { err = "WinHttpOpenRequest 失败"; return false; }

    // extraHeaders may be null (= WINHTTP_NO_ADDITIONAL_HEADERS).
    if (!WinHttpSendRequest(req.h, extraHeaders, extraHeaders ? (DWORD)-1L : 0, nullptr, 0, 0, 0)) {
        err = "连接 " + WideToUtf8(hostW) + " 失败 (" + WinHttpErrorText(GetLastError()) + ")";
        return false;
    }
    if (!WinHttpReceiveResponse(req.h, nullptr)) {
        err = "读取 " + WideToUtf8(hostW) + " 响应失败 (" + WinHttpErrorText(GetLastError()) + ")";
        return false;
    }
    DWORD code = 0, size = sizeof(code);
    WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &size, WINHTTP_NO_HEADER_INDEX);
    status = (long)code;
    return true;
}

// NAS request core shared by PostJson (with optional mTLS client certificate) and
// GetJson. An empty body sends no payload and no Content-Type header.
Response NasRequest(const wchar_t* method, const std::string& baseUrl, const std::string& path,
                    const std::string& jsonBody,
                    const std::string& clientCertThumbprint, int timeoutMs) {
    Response r;

    std::wstring fullUrl = ToWide(TrimSlash(baseUrl) + path);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, urlPath[1024] = {};
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = urlPath; uc.dwUrlPathLength = _countof(urlPath);
    if (!WinHttpCrackUrl(fullUrl.c_str(), (DWORD)fullUrl.size(), 0, &uc)) {
        r.error = "URL 解析失败: " + WideToUtf8(fullUrl);
        return r;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) { r.error = "NAS 地址必须使用 HTTPS"; return r; }
    std::wstring hostW(host, uc.dwHostNameLength);
    std::wstring pathW;
    if (uc.dwUrlPathLength > 0) pathW.assign(urlPath, uc.dwUrlPathLength); else pathW = L"/";

    Config config;
    config.Load();
    auto destination = ToWide(config.nas_lan_ip);
    HINTERNET hSession = WinHttpOpen(L"WRS/1.0", destination.empty() ? WINHTTP_ACCESS_TYPE_DEFAULT_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) { r.error = "WinHttpOpen 失败"; return r; }
    WinHttpSetTimeouts(hSession, 10000, 10000, timeoutMs, timeoutMs);

    HINTERNET hConn = WinHttpConnect(hSession, hostW.c_str(), uc.nPort, 0);
    HINTERNET hReq = nullptr;
    if (hConn) {
        hReq = WinHttpOpenRequest(hConn, method, pathW.c_str(), nullptr,
                                  WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                  WINHTTP_FLAG_SECURE);
    }

    if (!hReq) {
        r.error = "WinHttpOpenRequest 失败 (" + WideToUtf8(hostW) + ")";
        if (hConn) WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return r;
    }

    if (!destination.empty() && clientCertThumbprint.empty() && !WinHttpSetOption(hReq, WINHTTP_OPTION_RESOLUTION_HOSTNAME,
            destination.data(), static_cast<DWORD>((destination.size() + 1) * sizeof(wchar_t)))) {
        r.error = "无法设置 NAS 内网地址 (错误 " + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return r;
    }

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))) {
        r.error = "无法禁用 HTTPS 重定向";
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return r;
    }

    // mTLS client certificate.
    HCERTSTORE hStore = nullptr;
    PCCERT_CONTEXT pCert = nullptr;
    if (!clientCertThumbprint.empty()) {
        hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                               CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
        if (hStore) {
            CRYPT_HASH_BLOB blob{};
            std::vector<BYTE> hash = HexToBytes(clientCertThumbprint);
            blob.pbData = hash.data();
            blob.cbData = (DWORD)hash.size();
            pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING, 0,
                                               CERT_FIND_SHA1_HASH, &blob, nullptr);
            if (pCert) {
                // WINHTTP_OPTION_CLIENT_CERT_CONTEXT takes the CERT_CONTEXT struct
                // itself (sizeof(CERT_CONTEXT)), not a wrapper struct.
                if (!WinHttpSetOption(hReq, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                                      (LPVOID)pCert, sizeof(CERT_CONTEXT))) {
                    Log(LogLevel::Error, "设置客户端证书失败 (%d)", GetLastError());
                }
            } else {
                Log(LogLevel::Error, "未找到主机客户端证书 (指纹 %s)", clientCertThumbprint.c_str());
            }
        }
    } else {
        // Enrollment uses a signed CSR without a client TLS certificate.
        WinHttpSetOption(hReq, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                         WINHTTP_NO_CLIENT_CERT_CONTEXT, 0);
    }

    const bool hasBody = !jsonBody.empty();
    const wchar_t* headers = hasBody ? L"Content-Type: application/json\r\n" : nullptr;
    BOOL sent = WinHttpSendRequest(hReq, headers, hasBody ? (DWORD)-1L : 0,
                                   hasBody ? (LPVOID)jsonBody.data() : nullptr,
                                   (DWORD)jsonBody.size(), (DWORD)jsonBody.size(), 0);
    if (!sent) {
        r.error = "WinHttpSendRequest 失败 (错误 " + std::to_string(GetLastError()) + ")";
        goto cleanup;
    }

    if (!WinHttpReceiveResponse(hReq, nullptr)) {
        r.error = "WinHttpReceiveResponse 失败 (错误 " + std::to_string(GetLastError()) + ")";
        goto cleanup;
    }

    if (!IsNasServerCertificate(hReq)) {
        r.error = "NAS 服务端证书身份无效";
        goto cleanup;
    }

    {
        DWORD status = 0, statusSize = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
        r.status = (long)status;
    }

    {
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            std::vector<char> buf(avail);
            DWORD read = 0;
            if (!WinHttpReadData(hReq, buf.data(), avail, &read) || read == 0) break;
            r.body.append(buf.data(), read);
        }
    }

    r.ok = true;

cleanup:
    if (pCert) CertFreeCertificateContext(pCert);
    if (hStore) CertCloseStore(hStore, 0);
    WinHttpCloseHandle(hReq);
    if (hConn) WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);
    return r;
}

} // namespace

Response PostJson(const std::string& baseUrl, const std::string& path,
                  const std::string& jsonBody,
                  const std::string& clientCertThumbprint, int timeoutMs) {
    return NasRequest(L"POST", baseUrl, path, jsonBody, clientCertThumbprint, timeoutMs);
}

Response GetJson(const std::string& baseUrl, const std::string& path, int timeoutMs) {
    return NasRequest(L"GET", baseUrl, path, /*jsonBody=*/"", /*clientCert=*/"", timeoutMs);
}

// ---------------------------------------------------------------------------
// public internet
// ---------------------------------------------------------------------------
Response GetPublic(const std::string& url, int timeoutMs) {
    Response r;
    InetHandle session, conn, req;
    if (!OpenPublicGet(url, timeoutMs, L"Accept: application/json\r\n",
                       session, conn, req, r.status, r.error))
        return r;
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(req.h, &avail) && avail > 0) {
        std::vector<char> buf(avail);
        DWORD read = 0;
        if (!WinHttpReadData(req.h, buf.data(), avail, &read) || read == 0) break;
        r.body.append(buf.data(), read);
        if (r.body.size() > (8u << 20)) { r.error = "响应过大"; return r; }
    }
    r.ok = true;
    return r;
}

bool DownloadToFile(const std::string& url, const std::wstring& path, std::string& err,
                    const std::function<bool(uint64_t, uint64_t)>& onProgress) {
    InetHandle session, conn, req;
    long status = 0;
    if (!OpenPublicGet(url, 60000, nullptr, session, conn, req, status, err)) return false;
    if (status != 200) { err = "下载返回 HTTP " + std::to_string(status); return false; }

    uint64_t total = 0;
    {
        DWORD length = 0, size = sizeof(length);
        if (WinHttpQueryHeaders(req.h, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &length, &size, WINHTTP_NO_HEADER_INDEX))
            total = length;
    }

    std::wstring partial = path + L".part";
    HANDLE file = CreateFileW(partial.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        err = "无法创建文件 " + WideToUtf8(partial) + " (错误 " + std::to_string(GetLastError()) + ")";
        return false;
    }

    std::vector<char> buf(64 * 1024);
    uint64_t done = 0;
    bool ok = true, eof = false;
    while (ok && !eof) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req.h, &avail)) {
            err = "读取下载数据失败 (" + WinHttpErrorText(GetLastError()) + ")";
            ok = false;
            break;
        }
        if (avail == 0) break;
        while (avail > 0) {
            DWORD want = static_cast<DWORD>(std::min<size_t>(avail, buf.size())), read = 0;
            if (!WinHttpReadData(req.h, buf.data(), want, &read)) {
                err = "读取下载数据失败 (" + WinHttpErrorText(GetLastError()) + ")";
                ok = false;
                break;
            }
            if (read == 0) { eof = true; break; }
            DWORD written = 0;
            if (!WriteFile(file, buf.data(), read, &written, nullptr) || written != read) {
                err = "写入文件失败 (错误 " + std::to_string(GetLastError()) + ")";
                ok = false;
                break;
            }
            done += read;
            avail -= read;
            if (onProgress && !onProgress(done, total)) { err = "已取消"; ok = false; break; }
        }
    }
    CloseHandle(file);
    if (ok && total != 0 && done != total) { err = "下载不完整"; ok = false; }
    if (!ok) { DeleteFileW(partial.c_str()); return false; }
    if (!MoveFileExW(partial.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        err = "重命名下载文件失败 (错误 " + std::to_string(GetLastError()) + ")";
        DeleteFileW(partial.c_str());
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// high-level helpers
// ---------------------------------------------------------------------------
EnrollOutcome Enroll(const std::string& baseUrl, const std::string& mac,
                     const std::string& hostname, const std::string& csrPem,
                     const std::vector<std::string>& ips, int timeoutMs) {
    EnrollOutcome out;
    json::Value body = json::Value::MakeObject();
    body.set("protocol", json::Value::IntVal(kProtocolVersion));
    body.set("mac", json::Value::StrVal(mac));
    body.set("hostname", json::Value::StrVal(hostname));
    body.set("csr_pem", json::Value::StrVal(csrPem));
    json::Value arr = json::Value::MakeArray();
    for (const auto& ip : ips) arr.push_back(json::Value::StrVal(ip));
    body.set("ips", std::move(arr));

    Response r = PostJson(baseUrl, kApiEnroll, body.Dump(),
                          /*clientCert=*/"", timeoutMs);
    if (!r.ok) { out.msg = r.error; return out; }

    json::Value v;
    std::string perr;
    if (!json::Value::Parse(r.body, v, &perr)) { out.msg = "响应解析失败: " + perr; return out; }

    std::string state = v["state"].isString() ? v["state"].asString() : "";
    if (r.status == 200 && state == "approved") {
        if (const auto* c = v.find("cert_pem"); c && c->isString()) out.certPem = c->asString();
        if (const auto* c = v.find("ca_pem"); c && c->isString()) out.caPem = c->asString();
        if (const auto* k = v.find("nas_control_key"); k && k->isString()) out.controlKey = k->asString();
        out.approved = !out.certPem.empty() && !out.caPem.empty() && out.controlKey.size() == 64 &&
                       out.controlKey.find_first_not_of("0123456789abcdef") == std::string::npos;
        if (!out.approved) out.msg = "签发响应缺少主机证书或 CA";
    } else {
        out.msg = v["msg"].isString() ? v["msg"].asString() : "证书申请失败";
    }
    return out;
}

bool RegisterHost(const std::string& baseUrl, const std::string& mac,
                  const std::string& clientCertThumbprint,
                  const std::string& jsonRegisterBody,
                  int& heartbeatIntervalS, std::string& err,
                  bool* certError) {
    if (certError) *certError = false;
    Response r = PostJson(baseUrl, kApiRegister, jsonRegisterBody,
                          clientCertThumbprint, 10000);
    if (!r.ok) { err = r.error; return false; }
    json::Value v;
    std::string perr;
    if (!json::Value::Parse(r.body, v, &perr)) { err = "响应解析失败: " + perr; return false; }
    if (r.status != 200) {
        err = v["msg"].isString() ? v["msg"].asString() : ("HTTP " + std::to_string(r.status));
        // 403 on /register => NAS rejected the client certificate (code 2002).
        if (r.status == 403 && certError) *certError = true;
        return false;
    }
    if (const auto* p = v.find("heartbeat_interval_s"); p && p->isNumber())
        heartbeatIntervalS = (int)p->asInt();
    return true;
}

bool NasVersion(const std::string& baseUrl, std::string& version, std::string& err) {
    Response r = GetJson(baseUrl, kApiVersion, 10000);
    if (!r.ok) { err = r.error; return false; }
    if (r.status == 404) { err = "NAS 不支持版本查询，请先将 NAS 升级到带 /api/v1/version 的版本"; return false; }
    if (r.status != 200) { err = "版本查询返回 HTTP " + std::to_string(r.status); return false; }
    json::Value v;
    std::string perr;
    if (!json::Value::Parse(r.body, v, &perr)) { err = "响应解析失败: " + perr; return false; }
    if (!v["version"].isString() || v["version"].asString().empty()) { err = "响应缺少 version 字段"; return false; }
    version = v["version"].asString();
    return true;
}

bool Heartbeat(const std::string& baseUrl, const std::string& mac,
               const std::string& clientCertThumbprint, std::string& err) {
    std::string path = std::string("/api/v1/hosts/") + mac + "/heartbeat";
    std::string body = "{\"protocol\":1}";
    Response r = PostJson(baseUrl, path, body,
                          clientCertThumbprint, 10000);
    if (!r.ok) { err = r.error; return false; }
    if (r.status != 200) { err = "心跳返回 HTTP " + std::to_string(r.status); return false; }
    return true;
}

} // namespace wrs::http

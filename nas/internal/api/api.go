// Package api 提供 HTTPS REST 接口与前端静态页托管。
// 主机侧接口使用 mTLS（客户端证书）认证身份；前端接口使用会话 Cookie 或 Basic Auth。
package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"wrs-nas/internal/ca"
	"wrs-nas/internal/config"
	"wrs-nas/internal/desktop"
	"wrs-nas/internal/le"
	"wrs-nas/internal/passwordq"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/version"
	"wrs-nas/internal/wol"
)

// 业务错误码（与设计文档 §9.2 对齐，新增 2006）。
const (
	codeHostNotFound = 2001
	codeInvalidCert  = 2002 // 主机客户端证书缺失/无效
	codePushFailed   = 2003
	codeHostOffline  = 2004
	codeBadParam     = 2005
	codeNotEnrolled  = 2006 // 证书注册授权失败
)

// cmdResult 密码下发结果记录。
type cmdResult struct {
	CmdID  string    `json:"cmd_id"`
	Result string    `json:"result"`
	Time   time.Time `json:"time"`
}

// Server 聚合各依赖并暴露 HTTP 处理器。
type Server struct {
	windows     windowsCache
	loginLocks  sync.Map // MAC -> *sync.Mutex，串行处理手动下发、补发和自动登录
	store       *privateStore
	dialDesktop desktop.DialContext
	sendMagic   func([]byte) error
	desktops    desktopSessions
	identityMu  sync.RWMutex
	cfg         *config.Config
	reg         *registry.Registry
	queue       *passwordq.Queue
	caMgr       *ca.Manager
	pusher      *pusher.Client
	leMgr       *le.Manager
	webFS       fs.FS

	// selfCert WRS 自签证书（主机端口 mTLS + 管理端口 LE 未启用时的兜底）。
	selfCert tls.Certificate

	cmdMu  sync.Mutex
	cmdLog map[string]cmdResult
}

// New 创建 API 服务实例。webFS 为前端静态资源，可为 nil；leMgr 可为 nil（未启用 LE）。
func New(cfg *config.Config, reg *registry.Registry, queue *passwordq.Queue,
	caMgr *ca.Manager, pushCli *pusher.Client,
	leMgr *le.Manager, webFS fs.FS) (*Server, error) {
	if webFS == nil {
		webFS = emptyFS{}
	}
	selfCert, err := tls.LoadX509KeyPair(cfg.Server.TLSCert, cfg.Server.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("加载 WRS 自签证书失败: %w", err)
	}
	selfCert.Leaf, err = x509.ParseCertificate(selfCert.Certificate[0])
	if err != nil {
		return nil, err
	}
	store, err := openStore(cfg.StateFile, cfg.Server.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("加载 NAS 私有状态: %w", err)
	}
	return &Server{
		store:       store,
		sendMagic:   wol.Send,
		dialDesktop: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		cfg:         cfg,
		desktops:    desktopSessions{sessions: make(map[string]*desktopSession)},
		reg:         reg,
		queue:       queue,
		caMgr:       caMgr,
		pusher:      pushCli,
		leMgr:       leMgr,
		webFS:       webFS,
		selfCert:    selfCert,
		cmdLog:      make(map[string]cmdResult),
	}, nil
}

// emptyFS 无前端资源时的兜底。
type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

// FrontHandler 管理端口路由（8443）：前端静态页 + enroll 申请 + 管理接口 + healthz。
func (s *Server) FrontHandler() http.Handler {
	mux := http.NewServeMux()

	// 免认证：健康检查、版本查询（Windows 管理工具据此判断是否需要升级）；
	// 主机证书申请（首次申请时主机尚无证书）
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/v1/version", s.handleVersion)
	mux.HandleFunc("GET /api/v1/windows/{package}", s.windows.serve)
	mux.HandleFunc("POST /api/v1/hosts/enroll", s.handleEnroll)

	// 前端管理接口：Basic Auth
	mux.Handle("GET /api/v1/hosts", s.basicAuth(http.HandlerFunc(s.handleListHosts)))
	mux.Handle("DELETE /api/v1/hosts/{mac}", s.basicAuth(http.HandlerFunc(s.handleDeleteHost)))
	mux.Handle("POST /api/v1/hosts/{mac}/wake", s.basicAuth(http.HandlerFunc(s.handleWake)))
	mux.Handle("POST /api/v1/hosts/{mac}/password", s.basicAuth(http.HandlerFunc(s.handlePassword)))
	mux.Handle("GET /api/v1/hosts/{mac}/update", s.basicAuth(http.HandlerFunc(s.handleHostUpdate)))
	mux.Handle("POST /api/v1/hosts/{mac}/update", s.basicAuth(http.HandlerFunc(s.handleHostUpdate)))
	mux.Handle("GET /api/v1/hosts/{mac}/hooks", s.basicAuth(http.HandlerFunc(s.handleHooks)))
	mux.Handle("POST /api/v1/hosts/{mac}/hooks/run", s.basicAuth(http.HandlerFunc(s.handleHooks)))
	mux.Handle("POST /api/v1/hosts/{mac}/shutdown", s.basicAuth(http.HandlerFunc(s.handleShutdown)))
	mux.Handle("POST /api/v1/hosts/{mac}/stop", s.basicAuth(http.HandlerFunc(s.handleStop)))
	mux.Handle("POST /api/v1/hosts/{mac}/refresh", s.basicAuth(http.HandlerFunc(s.handleRefreshHost)))
	mux.Handle("GET /api/v1/hosts/{mac}/status", s.basicAuth(http.HandlerFunc(s.handleStatus)))

	mux.HandleFunc("POST /api/v1/session", s.login)
	mux.HandleFunc("DELETE /api/v1/session", s.logout)
	for _, pattern := range []string{"GET /api/v1/hosts/{mac}/schedules", "POST /api/v1/hosts/{mac}/schedules", "DELETE /api/v1/hosts/{mac}/schedules/{id}"} {
		mux.Handle(pattern, s.basicAuth(http.HandlerFunc(s.schedules)))
	}
	s.desktopRoutes(mux)
	s.updateRoutes(mux, os.Getenv("WRS_UPDATE_DIR"))

	// 前端静态页
	mux.Handle("/", http.FileServerFS(s.webFS))

	return s.logRequests(mux)
}

// HostHandler 主机端口路由（8444）：报备/心跳。TLS 层强制 mTLS（RequireAndVerifyClientCert）。
func (s *Server) HostHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/hosts/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/hosts/{mac}/heartbeat", s.handleHeartbeat)
	return s.logRequests(mux)
}

// frontCertificate 管理端口证书选择：LE 启用时用 LE 证书（热重载），否则 WRS 自签。
func (s *Server) frontCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s.leMgr != nil && s.leMgr.Enabled() {
		return s.leMgr.GetCertificate(nil)
	}
	return &s.selfCert, nil
}

// Run 启动两个 HTTPS 服务并在 ctx 取消时优雅关闭：
//   - 管理端口（cfg.Server.Listen，默认 8443）：LE 或自签证书，无客户端证书要求
//   - 主机端口（cfg.HostListen，默认 8444）：WRS 自签 + TLS 层强制客户端证书（mTLS）
func (s *Server) Run(ctx context.Context) error {
	// 主机端口：WRS 自签证书体系，mTLS 在传输层强制（无证书/伪造证书握手即断）
	hostSrv := &http.Server{
		Addr:    s.cfg.HostListen,
		Handler: s.HostHandler(),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{s.selfCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    s.caMgr.Pool(),
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: 10 * time.Second,
	}

	// 管理端口：浏览器访问（LE 证书免告警）与首次申请（首次绑定公钥）均无需客户端证书
	frontSrv := &http.Server{
		Addr:    s.cfg.Server.Listen,
		Handler: s.FrontHandler(),
		TLSConfig: &tls.Config{
			GetCertificate: s.frontCertificate,
			MinVersion:     tls.VersionTLS12,
		},
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, cancelScheduler := context.WithCancel(ctx)
	defer cancelScheduler()
	go s.scheduleLoop(ctx)
	defer s.closeDesktops("")
	errCh := make(chan error, 2)
	go func() {
		log.Printf("管理端口监听 %s（前端/管理接口%s）", s.cfg.Server.Listen, s.leNote())
		errCh <- frontSrv.ListenAndServeTLS("", "")
	}()
	go func() {
		log.Printf("主机端口监听 %s（mTLS 强制客户端证书，WRS 自签）", s.cfg.HostListen)
		errCh <- hostSrv.ListenAndServeTLS("", "")
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Println("收到退出信号，优雅关闭…")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = frontSrv.Shutdown(shutCtx)
		_ = hostSrv.Shutdown(shutCtx)
		return nil
	}
}

// leNote LE 状态描述（日志用）。
func (s *Server) leNote() string {
	if s.leMgr != nil && s.leMgr.Enabled() {
		return "，Let's Encrypt 证书"
	}
	return ""
}

// requireHostCert 校验请求携带主机客户端证书，返回证书 CN（=主机 MAC）。
// 证书链验证已由 TLS 层完成（VerifyClientCertIfGiven + ClientCAs）。
func (s *Server) requireHostCert(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", fmt.Errorf("缺少主机客户端证书")
	}
	cert := r.TLS.PeerCertificates[0]
	mac := config.NormalizeMAC(cert.Subject.CommonName)
	if s.reg.Get(mac).IdentityKey() != keyID(cert.RawSubjectPublicKeyInfo) {
		return "", fmt.Errorf("主机公钥与登记记录不匹配，请重新申请证书")
	}
	return mac, nil
}

// basicAuth 中间件：校验 Basic Auth（bcrypt 哈希比对）。
func (s *Server) basicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-WRS") == "1" {
			user := s.sessionUser(r)
			if user == "" {
				writeErr(w, 401, codeBadParam, "需要登录")
				return
			}
			r.SetBasicAuth(user, "")
			next.ServeHTTP(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="WRS"`)
			writeErr(w, http.StatusUnauthorized, codeBadParam, "需要认证")
			return
		}
		hash, exists := s.cfg.Auth.Users[user]
		if !exists || bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="WRS"`)
			writeErr(w, http.StatusUnauthorized, codeBadParam, "用户名或密码错误")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusRecorder 记录响应状态码。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(r.ResponseWriter).Hijack()
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status >= 400 {
			log.Printf("%s %s -> %d", r.Method, r.URL.Path, rec.status)
		}
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Only advertise Windows builds already available in memory.
func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"windows_version": s.windows.version(),
		"version":         version.String(),
		"release":         version.Release,
		"commit":          version.Commit,
	})
}

// NoteCmd 记录密码下发结果（供后台补发/过期任务回调）。
func (s *Server) NoteCmd(cmdID, result, detail string) {
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	s.cmdLog[cmdID] = cmdResult{CmdID: cmdID, Result: result, Time: time.Now()}
	if detail != "" {
		log.Printf("cmd %s -> %s (%s)", cmdID, result, detail)
	}
}

// PruneCmdLog 清理超过 age 的结果记录。
func (s *Server) PruneCmdLog(age time.Duration) {
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	cutoff := time.Now().Add(-age)
	for k, v := range s.cmdLog {
		if v.Time.Before(cutoff) {
			delete(s.cmdLog, k)
		}
	}
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr 输出统一错误响应。
func writeErr(w http.ResponseWriter, status, code int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "code": code, "msg": msg})
}

// newCmdID 生成随机 UUID v4 字符串。
func newCmdID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("cmd-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// decodeBody 解析 JSON 请求体（限制大小 64KB）。
func decodeBody(r *http.Request, v any) error {
	body := http.MaxBytesReader(nil, r.Body, 64<<10)
	dec := json.NewDecoder(body)
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

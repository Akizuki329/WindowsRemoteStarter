// Package pusher 实现 NAS → 主机监听端口的反向密码下发（mTLS HTTPS）。
// 主机监听端口要求客户端证书（双方证书均由 NAS 私有 CA 签发），实现双向认证。
package pusher

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"wrs-nas/internal/ca"
)

// ACK 状态码。
const (
	AckOK          = 0
	AckDecryptErr  = 1
	AckInternalErr = 2
	AckExpired     = 3
)

// PasswordMessage 下发到主机的消息（经 mTLS 通道加密传输）。
type PasswordMessage struct {
	CmdID    string `json:"cmd_id"`
	Username string `json:"username"`
	Password string `json:"password"`
	TS       int64  `json:"ts"`
}

// AckMessage 主机回执。
type AckMessage struct {
	CmdID  string `json:"cmd_id"`
	Status int    `json:"status"`
}

// Client mTLS 反向下发客户端。
type Client struct {
	httpClient *http.Client
}

// New 创建客户端。
// caPool 用于验证主机服务器证书；clientCert 为 NAS 自己的证书（供主机验证）。
func New(caPool *x509.CertPool, clientCert tls.Certificate) *Client {
	cfg := &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12, // Windows 主机端 Schannel(SSPI) 固定 TLS 1.2
	}
	return &Client{
		httpClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: cfg},
			Timeout:   10 * time.Second,
		},
	}
}

// ForHost identifies the reverse listener by its enrolled key, independent of DHCP.
func (c *Client) ForHost(mac, key string) *Client {
	transport := c.httpClient.Transport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	cfg := transport.TLSClientConfig
	cfg.ServerName = ca.HostDNSName(mac)
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf := cs.PeerCertificates[0]
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if hex.EncodeToString(sum[:]) != key {
			return fmt.Errorf("目标主机公钥不匹配")
		}
		return nil
	}
	return &Client{httpClient: &http.Client{Transport: transport, Timeout: c.httpClient.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// SendPassword 向主机 HTTPS 监听端口下发密码并解析回执。
// addr 形如 "192.168.1.50:15888"。
func (c *Client) SendPassword(addr string, msg PasswordMessage) (int, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("序列化消息失败: %w", err)
	}
	resp, err := c.post(addr, "/api/v1/password", body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, fmt.Errorf("读取回执失败: %w", err)
	}
	var ack AckMessage
	if err := json.Unmarshal(raw, &ack); err != nil {
		return 0, fmt.Errorf("解析回执失败: %w", err)
	}
	if ack.CmdID != msg.CmdID {
		return 0, fmt.Errorf("回执 cmd_id 不匹配: %q != %q", ack.CmdID, msg.CmdID)
	}
	return ack.Status, nil
}

// ShutdownMessage 关机命令（无敏感数据，mTLS 通道保证来源可信）。
type ShutdownMessage struct {
	CmdID  string `json:"cmd_id"`
	Reboot bool   `json:"reboot"` // true=重启，false=关机
	TS     int64  `json:"ts"`
}

// SendShutdown 下发关机/重启命令，返回主机 ACK 状态码。
func (c *Client) SendShutdown(addr string, msg ShutdownMessage) (int, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("序列化消息失败: %w", err)
	}
	resp, err := c.post(addr, "/api/v1/shutdown", body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, fmt.Errorf("读取回执失败: %w", err)
	}
	var ack AckMessage
	if err := json.Unmarshal(raw, &ack); err != nil {
		return 0, fmt.Errorf("解析回执失败: %w", err)
	}
	if ack.CmdID != msg.CmdID {
		return 0, fmt.Errorf("回执 cmd_id 不匹配: %q != %q", ack.CmdID, msg.CmdID)
	}
	return ack.Status, nil
}

// StopMessage 服务急停命令（服务收到后整个进程正常退出）。
type StopMessage struct {
	CmdID string `json:"cmd_id"`
	TS    int64  `json:"ts"`
}

// SendStop 下发服务急停命令，返回主机 ACK 状态码。
// 主机实现应走 SCM 正常停止流程（ControlService STOP）——正常退出不触发失败重启。
func (c *Client) SendStop(addr string, msg StopMessage) (int, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("序列化消息失败: %w", err)
	}
	resp, err := c.post(addr, "/api/v1/stop", body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, fmt.Errorf("读取回执失败: %w", err)
	}
	var ack AckMessage
	if err := json.Unmarshal(raw, &ack); err != nil {
		return 0, fmt.Errorf("解析回执失败: %w", err)
	}
	if ack.CmdID != msg.CmdID {
		return 0, fmt.Errorf("回执 cmd_id 不匹配: %q != %q", ack.CmdID, msg.CmdID)
	}
	return ack.Status, nil
}

// Ping checks whether a host's reverse listener responds.
func (c *Client) Ping(addr string) error {
	_, err := c.Probe(addr)
	return err
}

type HookStatus struct {
	State    string  `json:"state"`
	ExitCode *uint32 `json:"exit_code,omitempty"`
	Error    string  `json:"error,omitempty"`
	Log      string  `json:"log,omitempty"`
	Session  *uint32 `json:"session,omitempty"`
}

type HookResult struct {
	OK        bool                  `json:"ok"`
	Msg       string                `json:"msg,omitempty"`
	Available *bool                 `json:"available,omitempty"`
	Reason    string                `json:"reason,omitempty"`
	Hooks     []string              `json:"hooks"`
	Status    map[string]HookStatus `json:"hook_status,omitempty"`
}

// Hooks lists the local allowlist or starts one named script.
// Hook 只能运行在已登录用户的桌面（提权令牌）里，因此主机可能返回
// available=false + reason（no_session / not_admin / token_failed）。
func (c *Client) Hooks(addr, name string) (*HookResult, error) {
	path := "/api/v1/hooks"
	if name != "" {
		path += "/run"
	}
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return nil, err
	}
	resp, err := c.post(addr, path, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var result HookResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return nil, err
	}
	if !result.OK {
		if result.Msg != "" {
			return nil, fmt.Errorf("%s", result.Msg)
		}
		return nil, fmt.Errorf("Windows 未接受 Hook 请求")
	}
	return &result, nil
}

type HostUpdateStatus struct {
	State   string `json:"state"`
	Version string `json:"version"`
	Message string `json:"message"`
}

func (c *Client) HostUpdate(addr string, start bool) (*HostUpdateStatus, error) {
	path := "/api/v1/update/status"
	if start {
		path = "/api/v1/update/start"
	}
	resp, err := c.post(addr, path, []byte("{}"))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var status HostUpdateStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&status); err != nil {
		return nil, err
	}
	return &status, nil
}

// Probe also returns the Windows session state reported by newer hosts.
func (c *Client) Probe(addr string) (string, error) {
	resp, err := c.post(addr, "/api/v1/ping", []byte(`{"ts":0}`))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct {
		LoginState string `json:"login_state"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&result) == nil {
		switch result.LoginState {
		case "logged_out", "logging_in", "logged_in", "awaiting_provider", "login_failed":
			return result.LoginState, nil
		}
	}
	return "unknown", nil
}

// post mTLS POST 通用封装。
func (c *Client) post(addr, path string, body []byte) (*http.Response, error) {
	resp, err := c.httpClient.Post("https://"+addr+path,
		"application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("连接主机 %s 失败: %w", addr, err)
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		return nil, fmt.Errorf("主机返回 HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return resp, nil
}

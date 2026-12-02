// Package pusher 实现 NAS → 主机监听端口的反向密码下发（mTLS HTTPS）。
// 主机监听端口要求客户端证书（双方证书均由 NAS 私有 CA 签发），实现双向认证。
package pusher

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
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
	}
	return &Client{
		httpClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: cfg},
			Timeout:   10 * time.Second,
		},
	}
}

// SendPassword 向主机 HTTPS 监听端口下发密码并解析回执。
// addr 形如 "192.168.1.50:15888"；主机服务器证书 SAN 需包含该 IP。
func (c *Client) SendPassword(addr string, msg PasswordMessage) (int, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("序列化消息失败: %w", err)
	}
	resp, err := c.httpClient.Post("https://"+addr+"/api/v1/password",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("连接主机 %s 失败: %w", addr, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, fmt.Errorf("读取回执失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("主机返回 HTTP %d: %s", resp.StatusCode, string(raw))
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

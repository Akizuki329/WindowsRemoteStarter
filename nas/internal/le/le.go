// Package le 管理"管理端口"的 Let's Encrypt 证书：
// 自动签发（Cloudflare DNS-01）、每天检查一次、剩余有效期 < 5 天自动续签、TLS 热重载。
// 仅用于前端浏览器访问（8443）；主机侧 mTLS（8444）仍使用 WRS 自签证书体系，互不影响。
package le

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

const (
	// RenewBeforeDays 剩余有效期低于该天数时自动续签。
	RenewBeforeDays = 5
	// CheckInterval 每日检查间隔。
	CheckInterval = 24 * time.Hour
)

const (
	certFileName = "fullchain.pem"
	keyFileName  = "privkey.pem"
)

// Manager LE 证书管理器。
type Manager struct {
	enabled bool
	staging bool // true 时使用 LE Staging 环境（测试用，证书浏览器不信任、不限流）
	domain  string
	email   string
	dir     string

	mu   sync.Mutex
	cert *tls.Certificate // 当前证书（热重载：续签后原子替换）
}

// New 创建管理器（enabled=false 时所有操作均为空操作）。
// staging=true 时使用 Let's Encrypt Staging 环境（仅流程验证，浏览器不信任其证书）。
func New(enabled, staging bool, domain, email, dir string) *Manager {
	return &Manager{enabled: enabled, staging: staging, domain: domain, email: email, dir: dir}
}

// Enabled 是否启用。
func (m *Manager) Enabled() bool { return m.enabled }

// Ensure 启动时调用：加载已有证书；缺失或剩余 <5 天则签发/续签。
func (m *Manager) Ensure(ctx context.Context) error {
	if !m.enabled {
		return nil
	}
	cert, err := m.loadFromDisk()
	if err != nil {
		log.Printf("[le] 本地证书不可用（%v），开始签发…", err)
	} else if daysLeft(cert.Leaf) > RenewBeforeDays {
		m.mu.Lock()
		m.cert = cert
		m.mu.Unlock()
		log.Printf("[le] 使用现有证书（剩余 %.0f 天）", daysLeft(cert.Leaf))
		return nil
	} else {
		log.Printf("[le] 证书剩余 %.0f 天（< %d 天），开始续签…", daysLeft(cert.Leaf), RenewBeforeDays)
	}
	return m.obtain(ctx)
}

// RunRenewLoop 后台每日检查：剩余 <5 天自动续签（阻塞，需在 goroutine 中运行）。
func (m *Manager) RunRenewLoop(ctx context.Context) {
	if !m.enabled {
		return
	}
	ticker := time.NewTicker(CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			cert := m.cert
			m.mu.Unlock()
			if cert == nil || cert.Leaf == nil {
				continue
			}
			left := daysLeft(cert.Leaf)
			if left <= RenewBeforeDays {
				log.Printf("[le] 每日检查：证书剩余 %.0f 天，自动续签…", left)
				if err := m.obtain(ctx); err != nil {
					log.Printf("[le] 续签失败（明天重试）: %v", err)
				}
			}
		}
	}
}

// GetCertificate 供 tls.Config 使用：每次握手取当前证书（续签后自动生效，无需重启）。
func (m *Manager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert == nil {
		return nil, fmt.Errorf("LE 证书尚未就绪")
	}
	return m.cert, nil
}

// obtain 签发/续签证书并写入磁盘 + 热更新缓存。
func (m *Manager) obtain(ctx context.Context) error {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成账户密钥失败: %w", err)
	}
	user := &acmeUser{Email: m.email, key: privKey}

	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048
	if m.staging {
		cfg.CADirURL = lego.LEDirectoryStaging
		log.Printf("[le] 使用 Let's Encrypt Staging 环境（测试）")
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("创建 ACME 客户端失败: %w", err)
	}

	// Cloudflare DNS-01：Token 从 CF_DNS_API_TOKEN / CLOUDFLARE_DNS_API_TOKEN 环境变量读取
	cfCfg := cloudflare.NewDefaultConfig()
	if cfCfg.AuthToken == "" {
		cfCfg.AuthToken = firstEnv("CF_DNS_API_TOKEN", "CLOUDFLARE_DNS_API_TOKEN")
	}
	provider, err := cloudflare.NewDNSProviderConfig(cfCfg)
	if err != nil {
		return fmt.Errorf("初始化 Cloudflare DNS 提供者失败（请检查 CF_DNS_API_TOKEN）: %w", err)
	}
	if err := client.Challenge.SetDNS01Provider(provider,
		dns01.AddDNSTimeout(120*time.Second),
		dns01.WrapPreCheck(func(domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
			log.Printf("[le] DNS-01 挑战：等待 TXT 记录 %s 生效…", fqdn)
			ok, err := check(fqdn, value)
			log.Printf("[le] DNS-01 挑战结果：%v %v", ok, err)
			return ok, err
		}),
	); err != nil {
		return fmt.Errorf("配置 DNS-01 提供者失败: %w", err)
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return fmt.Errorf("ACME 账户注册失败: %w", err)
	}
	user.Registration = reg

	req := certificate.ObtainRequest{
		Domains: []string{m.domain},
		Bundle:  true,
	}
	certRes, err := client.Certificate.Obtain(req)
	if err != nil {
		return fmt.Errorf("签发证书失败: %w", err)
	}
	log.Printf("[le] 证书签发成功（%s）", m.domain)

	// 落盘（供宿主机检查/备份；容器重启后从此处恢复）
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return fmt.Errorf("创建证书目录失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(m.dir, certFileName), certRes.Certificate, 0o644); err != nil {
		return fmt.Errorf("写入证书失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(m.dir, keyFileName), certRes.PrivateKey, 0o600); err != nil {
		return fmt.Errorf("写入私钥失败: %w", err)
	}

	// 热更新缓存
	cert, err := tls.X509KeyPair(certRes.Certificate, certRes.PrivateKey)
	if err != nil {
		return fmt.Errorf("加载新证书失败: %w", err)
	}
	cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	m.mu.Lock()
	m.cert = &cert
	m.mu.Unlock()
	log.Printf("[le] 证书已生效（有效期至 %s）", cert.Leaf.NotAfter.Local().Format(time.RFC3339))
	return nil
}

// loadFromDisk 从 CertDir 加载证书；不存在/无效返回错误。
func (m *Manager) loadFromDisk() (*tls.Certificate, error) {
	certPath := filepath.Join(m.dir, certFileName)
	keyPath := filepath.Join(m.dir, keyFileName)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("加载证书失败: %w", err)
	}
	cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	if cert.Leaf == nil {
		return nil, fmt.Errorf("证书解析失败")
	}
	return &cert, nil
}

// daysLeft 剩余有效天数。
func daysLeft(cert *x509.Certificate) float64 {
	if cert == nil {
		return -1
	}
	return time.Until(cert.NotAfter).Hours() / 24
}

// firstEnv 返回第一个非空环境变量的值。
func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

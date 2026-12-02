// Package ca 提供主机证书签发能力：加载私有 CA，从 CSR 签发主机证书（mTLS 用）。
package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// Manager 持有签发主机证书所需的 CA 证书与私钥。
type Manager struct {
	cert *x509.Certificate
	key  crypto.Signer
	pool *x509.CertPool
	pem  []byte // CA 证书原始 PEM（下发给主机安装）
}

// Load 从磁盘加载私有 CA（certPath/keyPath 由 gen-certs.sh 生成）。
func Load(certPath, keyPath string) (*Manager, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 证书失败: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 私钥失败: %w", err)
	}
	return LoadBytes(certPEM, keyPEM)
}

// LoadBytes 从 PEM 字节加载 CA（测试与内嵌场景用）。
func LoadBytes(certPEM, keyPEM []byte) (*Manager, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("CA 证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 证书失败: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("CA 私钥 PEM 解析失败")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		// 兼容 PKCS#1（openssl genrsa 生成的密钥）
		key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 CA 私钥失败: %w", err)
		}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA 私钥不是签名密钥")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &Manager{cert: cert, key: signer, pool: pool, pem: certPEM}, nil
}

// Pool 返回 CA 证书池（用于 mTLS 校验主机证书）。
func (m *Manager) Pool() *x509.CertPool { return m.pool }

// CARawPEM 返回 CA 证书 PEM（随主机证书一并下发，供主机安装信任）。
func (m *Manager) CARawPEM() []byte { return m.pem }

// SignHostCSR 校验并签发主机证书。
// mac 必须与 CSR 的 CN 一致；SAN 优先沿用 CSR 内容，CSR 未携带 IP SAN 时用 fallbackIPs 兜底。
// 签发的证书同时具备客户端与服务端用途（注册时作客户端证书，反向监听时作服务器证书）。
func (m *Manager) SignHostCSR(csrPEM []byte, mac string, fallbackIPs []net.IP, validity time.Duration) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("CSR PEM 解析失败")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CSR 失败: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR 签名无效: %w", err)
	}
	if !strings.EqualFold(csr.Subject.CommonName, mac) {
		return nil, fmt.Errorf("CSR 的 CN(%q) 与主机 MAC(%q) 不一致", csr.Subject.CommonName, mac)
	}
	ips := append([]net.IP(nil), csr.IPAddresses...)
	if len(ips) == 0 {
		ips = append(ips, fallbackIPs...)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("生成序列号失败: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: mac},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), csr.DNSNames...),
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.cert, csr.PublicKey, m.key)
	if err != nil {
		return nil, fmt.Errorf("签发证书失败: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

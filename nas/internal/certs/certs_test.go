package certs

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wrs-nas/internal/ca"
)

func testOptions(dir string) Options {
	return Options{
		CACertPath:     filepath.Join(dir, "ca.crt"),
		CAKeyPath:      filepath.Join(dir, "ca.key"),
		ServerCertPath: filepath.Join(dir, "nas.crt"),
		ServerKeyPath:  filepath.Join(dir, "nas.key"),
		Hosts:          []string{"nas.local"},
		IPs:            []string{"192.168.3.201"},
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	return data
}

func parseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("证书解析失败: %v", err)
	}
	return cert
}

func TestEnsureCreatesCAAndServerCert(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)

	created, err := Ensure(opt)
	if err != nil {
		t.Fatalf("自动生成证书失败: %v", err)
	}
	if !created {
		t.Error("首次调用应创建证书")
	}
	for _, name := range []string{"ca.crt", "ca.key", "nas.crt", "nas.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("缺少文件 %s: %v", name, err)
		}
	}

	caCert := parseCert(t, readFile(t, opt.CACertPath))
	if !caCert.IsCA {
		t.Error("ca.crt 不是 CA 证书")
	}
	leaf := parseCert(t, readFile(t, opt.ServerCertPath))

	// 证书链、SAN 与用途验证。
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "nas.local", CurrentTime: time.Now()}); err != nil {
		t.Errorf("服务器证书链或 DNS SAN 校验失败: %v", err)
	}
	hasIP := false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("192.168.3.201")) {
			hasIP = true
		}
	}
	if !hasIP {
		t.Errorf("服务器证书缺少 IP SAN 192.168.3.201: %v", leaf.IPAddresses)
	}
	hasClientAuth := false
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
		}
	}
	if !hasClientAuth {
		t.Error("服务器证书缺少 ClientAuth 用途（NAS 作为 mTLS 客户端需要）")
	}
	if _, err := tls.X509KeyPair(readFile(t, opt.ServerCertPath), readFile(t, opt.ServerKeyPath)); err != nil {
		t.Errorf("证书与私钥不匹配: %v", err)
	}

	// 生成的文件应能被 ca 包直接加载（真正的兼容性检查）。
	if _, err := ca.Load(opt.CACertPath, opt.CAKeyPath); err != nil {
		t.Errorf("ca.Load 无法加载自动生成的 CA: %v", err)
	}
}

func TestEnsureIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)
	if _, err := Ensure(opt); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, name := range []string{"ca.crt", "ca.key", "nas.crt", "nas.key"} {
		before[name] = readFile(t, filepath.Join(dir, name))
	}

	created, err := Ensure(opt)
	if err != nil {
		t.Fatalf("二次调用失败: %v", err)
	}
	if created {
		t.Error("证书已有效时不应重新生成")
	}
	for name, want := range before {
		if got := readFile(t, filepath.Join(dir, name)); !bytes.Equal(got, want) {
			t.Errorf("文件 %s 被意外改写", name)
		}
	}
}

func TestEnsureReissuesServerCertWhenSANChanges(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)
	if _, err := Ensure(opt); err != nil {
		t.Fatal(err)
	}
	caBefore := readFile(t, opt.CACertPath)

	opt.IPs = []string{"192.168.3.201", "10.0.0.8"}
	created, err := Ensure(opt)
	if err != nil {
		t.Fatalf("SAN 变化后重新签发失败: %v", err)
	}
	if !created {
		t.Error("SAN 不覆盖时应该重新签发服务器证书")
	}
	if !bytes.Equal(caBefore, readFile(t, opt.CACertPath)) {
		t.Error("重新签发服务器证书时不应重建 CA")
	}
	leaf := parseCert(t, readFile(t, opt.ServerCertPath))
	found := false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("10.0.0.8")) {
			found = true
		}
	}
	if !found {
		t.Errorf("新证书缺少 10.0.0.8: %v", leaf.IPAddresses)
	}
}

func TestEnsureInvalidIP(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)
	opt.IPs = []string{"not-an-ip"}

	if _, err := Ensure(opt); err == nil || !strings.Contains(err.Error(), "not-an-ip") {
		t.Fatalf("非法 IP 应报错，实际: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("参数校验失败时不应写入文件，实际: %v", entries)
	}
}

func TestEnsureHalfCAErrors(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)
	if _, err := Ensure(opt); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(opt.CAKeyPath); err != nil {
		t.Fatal(err)
	}

	_, err := Ensure(opt)
	if err == nil || !strings.Contains(err.Error(), "不完整") {
		t.Fatalf("CA 缺私钥时应明确报错，实际: %v", err)
	}
}

func TestEnsureRegeneratesServerCertWithoutKey(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)
	if _, err := Ensure(opt); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(opt.ServerKeyPath); err != nil {
		t.Fatal(err)
	}

	created, err := Ensure(opt)
	if err != nil {
		t.Fatalf("服务器私钥缺失时应可重新签发: %v", err)
	}
	if !created {
		t.Error("应重新签发服务器证书")
	}
	if _, err := tls.LoadX509KeyPair(opt.ServerCertPath, opt.ServerKeyPath); err != nil {
		t.Errorf("重新签发后证书/私钥不可用: %v", err)
	}
}

// 外部证书（例如 Let's Encrypt）不能被自动生成流程覆盖。
func TestEnsurePreservesExternalCert(t *testing.T) {
	dir := t.TempDir()
	opt := testOptions(dir)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "external.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"nas.local"},
		IPAddresses:  []net.IP{net.ParseIP("192.168.3.201")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(opt.ServerCertPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opt.ServerKeyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	created, err := Ensure(opt)
	if err != nil {
		t.Fatalf("遇到外部证书不应失败: %v", err)
	}
	if !created {
		t.Error("CA 应被创建")
	}
	if got := readFile(t, opt.ServerCertPath); !bytes.Equal(got, certPEM) {
		t.Error("外部服务器证书被覆盖了")
	}
	if got := readFile(t, opt.ServerKeyPath); !bytes.Equal(got, keyPEM) {
		t.Error("外部服务器私钥被覆盖了")
	}
}

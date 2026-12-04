package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"wrs-nas/internal/enrollment"
)

// loadOrEnroll 加载本地证书；不存在则发起申请。
func loadOrEnroll(cfg config) (tls.Certificate, *x509.CertPool) {
	certPath := filepath.Join(cfg.certDir, cfg.mac+".crt")
	keyPath := filepath.Join(cfg.certDir, cfg.mac+".key")
	caPath := filepath.Join(cfg.certDir, "ca.crt")

	if fileExists(certPath) && fileExists(keyPath) && fileExists(caPath) {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			log.Fatalf("加载证书失败: %v", err)
		}
		log.Printf("使用已有证书 %s", certPath)
		return cert, loadCAPool(caPath)
	}

	log.Printf("未找到证书，发起证书申请…")

	// 生成密钥对 + CSR（CN=MAC，IP SAN=监听 IP）
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	host := strings.Split(cfg.listen, ":")[0]
	csrTmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: cfg.mac},
		IPAddresses: []net.IP{net.ParseIP(host)},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, key)
	if err != nil {
		log.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	certPEM, caPEM, err := enrollment.Request(cfg.nas,
		cfg.mac, "SIM-PC", string(csrPEM), host)
	if err != nil {
		log.Fatalf("证书申请失败: %v", err)
	}

	// 校验证书由下发 CA 签发且 CN 正确，然后保存
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		log.Fatal("下发 CA 无法解析")
	}
	if err := verifyHostCert(certPEM, cfg.mac, pool); err != nil {
		log.Fatalf("下发证书校验失败: %v", err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEMOut := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.MkdirAll(cfg.certDir, 0o700); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEMOut, 0o600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		log.Fatal(err)
	}
	log.Printf("证书已签发并保存到 %s", cfg.certDir)

	cert, err := tls.X509KeyPair(certPEM, keyPEMOut)
	if err != nil {
		log.Fatal(err)
	}
	return cert, pool
}

// verifyHostCert 校验证书由 CA 签发且 CN 与 MAC 一致。
func verifyHostCert(certPEM []byte, mac string, pool *x509.CertPool) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("链验证失败: %w", err)
	}
	if !strings.EqualFold(cert.Subject.CommonName, mac) {
		return fmt.Errorf("证书 CN(%q) 与 MAC(%q) 不一致", cert.Subject.CommonName, mac)
	}
	return nil
}

func loadCAPool(path string) *x509.CertPool {
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		log.Fatal("CA 解析失败")
	}
	return pool
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func register(client *http.Client, cfg config, host string, port int) error {
	body, _ := json.Marshal(map[string]any{
		"protocol": 1,
		"mac":      cfg.mac,
		"host": map[string]any{
			"hostname": "SIM-PC", "os": "Windows 11 Pro 23H2", "arch": "x64",
			"cpu": "Intel(R) Core(TM) i7-12700", "memory_gb": 32,
		},
		"network": map[string]any{"ips": []string{host}, "listen_port": port},
	})
	resp, err := client.Post(cfg.register+"/api/v1/hosts/register",
		"application/json", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func heartbeat(client *http.Client, cfg config) error {
	resp, err := client.Post(cfg.register+"/api/v1/hosts/"+cfg.mac+"/heartbeat",
		"application/json", strings.NewReader(`{"protocol":1}`))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

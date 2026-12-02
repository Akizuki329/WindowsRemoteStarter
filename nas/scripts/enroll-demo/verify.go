package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// verifyRegister 用新证书做一次 mTLS 报备，验证证书立即可用。
// 注意：此处 RootCAs=下发的 CA，严格验证 NAS 证书——与申请阶段的 TOFU 形成对比。
func verifyRegister(nas, mac string, certPEM, keyPEM, caPEM []byte) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			},
		},
		Timeout: 5 * time.Second,
	}
	body, _ := json.Marshal(map[string]any{
		"protocol": 1,
		"mac":      mac,
		"host": map[string]any{
			"hostname": "enroll-demo", "os": "Linux", "arch": "amd64",
		},
		"network": map[string]any{
			"ips":         []string{detectLocalIP()},
			"listen_port": 0, // demo 不监听，仅验证报备
		},
	})
	resp, err := client.Post(nas+"/api/v1/hosts/register",
		"application/json", strings.NewReader(string(body)))
	if err != nil {
		log.Printf("⚠️ mTLS 报备验证失败（不影响已申请的证书）: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		log.Println("✅ mTLS 报备验证成功：申请的证书已可正常用于主机身份认证")
	} else {
		log.Printf("⚠️ 报备验证返回 HTTP %d", resp.StatusCode)
	}
}

// printCertInfo 打印证书关键信息。
func printCertInfo(certPEM []byte) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	log.Printf("证书信息：CN=%s 颁发者=%s", cert.Subject.CommonName, cert.Issuer.CommonName)
	log.Printf("  有效期：%s ~ %s",
		cert.NotBefore.Local().Format(time.RFC3339), cert.NotAfter.Local().Format(time.RFC3339))
	log.Printf("  SAN：IP=%v DNS=%v", cert.IPAddresses, cert.DNSNames)
}

// detectLocalIP 探测本机局域网 IP（CSR 的 IP SAN 用）。
func detectLocalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

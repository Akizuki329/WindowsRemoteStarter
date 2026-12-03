// simhost 模拟目标主机侧的 Windows 服务行为，用于 NAS 服务独立联调。
//
// 流程（与设计一致）：
//  1. 首次运行：本地无证书 → 生成密钥对 + CSR（CN=MAC，含 IP SAN）→ 向 NAS 发起证书申请（长轮询）
//     → 等待管理员在前端批准 → 校验并保存签发的证书与 CA
//  2. 凭证书以 mTLS 报备（每 3s 重试直至应答）
//  3. 开启 HTTPS 监听端口（要求客户端证书，即 mTLS），等待 NAS 反向密码下发
//  4. 每 30s 心跳确认 NAS 在线，失败回到报备步骤
//
// 用法（在 nas/ 目录下）:
//
//	go run scripts/simhost/main.go \
//	  -nas https://127.0.0.1:8443 \
//	  -mac AA:BB:CC:DD:EE:FF \
//	  -listen 127.0.0.1:15888
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

type config struct {
	nas      string // 管理端口（证书申请）
	register string // 主机端口（报备/心跳，mTLS）
	mac      string
	listen   string
	certDir  string
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.nas, "nas", "https://127.0.0.1:8443", "NAS 管理端口（证书申请）")
	flag.StringVar(&cfg.register, "register", "", "NAS 主机端口（报备/心跳，默认由 -nas 推导：同主机换 8444 端口）")
	flag.StringVar(&cfg.mac, "mac", "AA:BB:CC:DD:EE:FF", "主机 MAC（证书 CN）")
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:15888", "监听地址（NAS 反向连接目标）")
	flag.StringVar(&cfg.certDir, "certdir", "./simhost-certs", "证书保存目录")
	flag.Parse()
	if cfg.register == "" {
		cfg.register = deriveHostURL(cfg.nas)
	}
	log.Printf("申请地址 %s / 报备地址 %s", cfg.nas, cfg.register)

	host, portStr, err := net.SplitHostPort(cfg.listen)
	if err != nil {
		log.Fatalf("无效监听地址 %q: %v", cfg.listen, err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		log.Fatalf("无效端口 %q: %v", portStr, err)
	}

	// 1. 加载或申请证书
	hostCert, caPool := loadOrEnroll(cfg)

	// 2. mTLS 报备（每 3s 重试直至正确应答）
	hostClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      caPool,
				Certificates: []tls.Certificate{hostCert},
				MinVersion:   tls.VersionTLS12,
			},
		},
		Timeout: 5 * time.Second,
	}
	for {
		if err := register(hostClient, cfg, host, port); err != nil {
			log.Printf("报备失败（3s 后重试）: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		break
	}
	log.Printf("报备成功（mTLS 证书身份 %s）", cfg.mac)

	// 3. 开启 mTLS HTTPS 监听（要求 NAS 客户端证书）
	ln, err := tls.Listen("tcp", cfg.listen, &tls.Config{
		Certificates: []tls.Certificate{hostCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		log.Fatalf("监听失败: %v", err)
	}
	log.Printf("监听 %s（mTLS），等待 NAS 反向密码下发", cfg.listen)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/password", handlePassword)
	mux.HandleFunc("POST /api/v1/shutdown", handleShutdown)
	mux.HandleFunc("POST /api/v1/stop", handleStop)
	mux.HandleFunc("POST /api/v1/ping", handlePing)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	// 4. 心跳（每 30s）
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			if err := heartbeat(hostClient, cfg); err != nil {
				log.Printf("心跳失败: %v", err)
			} else {
				log.Printf("心跳成功")
			}
		}
	}()

	log.Fatal(srv.Serve(ln))
}

// deriveHostURL 从管理端口地址推导主机端口地址（同主机，端口替换为 8444）。
func deriveHostURL(nas string) string {
	if i := strings.LastIndex(nas, ":"); i > 5 { // "https://" 之后的冒号
		return nas[:i] + ":8444"
	}
	return nas + ":8444"
}

// WRS NAS 服务入口：HTTPS API（mTLS 主机接口 + Basic Auth 前端接口）+ 静态页 + 后台维护。
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"os/signal"
	"syscall"
	"time"

	"wrs-nas/internal/api"
	"wrs-nas/internal/ca"
	"wrs-nas/internal/config"
	"wrs-nas/internal/enrollment"
	"wrs-nas/internal/passwordq"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/web"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "配置文件路径")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("配置加载失败: %v", err)
	}

	// 私有 CA（签发主机证书 + 验证主机客户端证书）
	caMgr, err := ca.Load(cfg.CA.Cert, cfg.CA.Key)
	if err != nil {
		log.Fatalf("加载私有 CA 失败: %v", err)
	}

	// NAS 自身证书（作 mTLS 反向下发的客户端证书）
	nasCert, err := tls.LoadX509KeyPair(cfg.Server.TLSCert, cfg.Server.TLSKey)
	if err != nil {
		log.Fatalf("加载服务器证书失败: %v", err)
	}

	reg := registry.New()
	queue := passwordq.New(time.Duration(cfg.PasswordTTLS) * time.Second)
	enrollMgr := enrollment.New()
	pushCli := pusher.New(caMgr.Pool(), nasCert)
	srv := api.New(cfg, reg, queue, caMgr, enrollMgr, pushCli, web.FS)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 后台维护：主机 TTL、亮机超时、暂存密码 TTL、审批记录与下发结果清理
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				reg.SweepExpired(
					time.Duration(cfg.HostTTLS)*time.Second,
					time.Duration(cfg.WakeTimeoutS)*time.Second,
					now,
				)
				for _, cmdID := range queue.Cleanup(now) {
					srv.NoteCmd(cmdID, "expired", "暂存超时销毁")
				}
				enrollMgr.Sweep(time.Hour, now)
				srv.PruneCmdLog(time.Hour)
			}
		}
	}()

	if err := srv.Run(ctx); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}

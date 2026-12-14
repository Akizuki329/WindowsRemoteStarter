// WRS NAS 服务入口：HTTPS API（mTLS 主机接口 + Basic Auth 前端接口）+ 静态页 + 后台维护。
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"wrs-nas/internal/api"
	"wrs-nas/internal/ca"
	"wrs-nas/internal/certs"
	"wrs-nas/internal/config"
	"wrs-nas/internal/le"
	"wrs-nas/internal/passwordq"
	"wrs-nas/internal/pusher"
	"wrs-nas/internal/registry"
	"wrs-nas/internal/version"
	"wrs-nas/web"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "配置文件路径（文件不存在时从 WRS_* 环境变量构建）")
	writeCfgPath := flag.String("write-config", "", "把生效配置写入该路径（含 bcrypt 哈希，便于检查/复用；为空则不写）")
	showVersion := flag.Bool("version", false, "打印构建版本后退出")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String())
		return
	}
	log.Printf("WRS NAS 服务 %s", version.String())

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("配置加载失败: %v", err)
	}

	// Docker 部署：证书缺失时自动生成（CA + NAS 证书），已有有效证书则原样复用。
	if cfg.AutoCerts {
		if len(cfg.CertIPs) == 0 {
			log.Printf("提示: 未设置 WRS_NAS_IP，自动生成的证书只含 localhost/127.0.0.1；请填 NAS 的局域网 IP，否则浏览器会报证书不匹配")
		}
		created, err := certs.Ensure(certs.Options{
			CACertPath:     cfg.CA.Cert,
			CAKeyPath:      cfg.CA.Key,
			ServerCertPath: cfg.Server.TLSCert,
			ServerKeyPath:  cfg.Server.TLSKey,
			Hosts:          cfg.CertHosts,
			IPs:            cfg.CertIPs,
			Validity:       certs.DefaultValidity,
		})
		if err != nil {
			log.Fatalf("自动生成证书失败: %v", err)
		}
		if created {
			log.Printf("证书已就绪：CA=%s，服务器证书=%s（浏览器需信任 ca.crt）", cfg.CA.Cert, cfg.Server.TLSCert)
		}
	}

	if *writeCfgPath != "" {
		data, err := cfg.Marshal()
		if err != nil {
			log.Fatalf("生成配置失败: %v", err)
		}
		if err := os.WriteFile(*writeCfgPath, data, 0o600); err != nil {
			log.Fatalf("写入配置 %s 失败: %v", *writeCfgPath, err)
		}
		log.Printf("已将生效配置写入 %s（含 bcrypt 哈希，请妥善保管）", *writeCfgPath)
	}

	log.Printf("配置就绪：HTTPS 监听 %s，管理用户 %d 个", cfg.Server.Listen, len(cfg.Auth.Users))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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

	if cfg.StateFile == "" {
		cfg.StateFile = filepath.Join(filepath.Dir(cfg.CA.Cert), "hosts.json")
	}
	reg := registry.New()
	// 主机列表持久化：恢复记忆（重启后离线主机仍显示在列表，亮机无需手动输 MAC）
	if cfg.StateFile != "" {
		if raw, err := os.ReadFile(cfg.StateFile); err == nil {
			var list []registry.PersistedEntry
			if err := json.Unmarshal(raw, &list); err != nil {
				log.Fatalf("读取主机绑定失败: %v", err)
			} else {
				reg.Restore(list)
				log.Printf("已从 %s 恢复 %d 台主机记录", cfg.StateFile, len(list))
			}
		} else if !os.IsNotExist(err) {
			log.Fatal(err)
		}
	}
	queue := passwordq.New(time.Duration(cfg.PasswordTTLS) * time.Second)
	pushCli := pusher.New(caMgr.Pool(), nasCert)

	// Let's Encrypt（管理端口证书，可选）：启动时签发/续签 + 每日检查自动续期
	leMgr := le.New(cfg.LE.Enable, cfg.LE.Staging, cfg.LE.Domain, cfg.LE.Email, cfg.LE.CertDir)
	if err := leMgr.Ensure(ctx); err != nil {
		log.Fatalf("Let's Encrypt 证书准备失败: %v", err)
	}
	go leMgr.RunRenewLoop(ctx)

	srv, err := api.New(cfg, reg, queue, caMgr, pushCli, leMgr, web.FS)
	if err != nil {
		log.Fatalf("初始化 API 失败: %v", err)
	}

	refresh := make(chan os.Signal, 1)
	signal.Notify(refresh, syscall.SIGHUP)
	defer signal.Stop(refresh)
	go func() {
		for {
			srv.RefreshWindows(ctx)
			select {
			case <-ctx.Done():
				return
			case <-refresh:
			}
		}
	}()

	// 后台维护：主机 TTL、亮机超时、暂存密码 TTL、下发结果清理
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
				srv.PruneCmdLog(time.Hour)
				// 周期持久化主机列表（含记忆的可达 IP）
				if err := srv.SaveState(); err != nil {
					log.Printf("保存主机状态失败: %v", err)
				}
			}
		}
	}()

	if err := srv.Run(ctx); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}

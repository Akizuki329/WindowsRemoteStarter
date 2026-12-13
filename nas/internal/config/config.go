// Package config 负责加载与校验 NAS 服务配置。
//
// 配置来源优先级（后者覆盖前者）：
//  1. 内置默认值
//  2. YAML 配置文件（可以不存在）
//  3. 环境变量（WRS_*）
//
// 因此 Docker 部署时无需准备 config.yaml，也不用在宿主机安装 Go 生成密码哈希：
// 只需要通过环境变量传入证书路径与管理员的明文密码，服务启动时自动完成 bcrypt 哈希。
// 注意：主机信息不在配置文件中——主机由反向报备动态注册并驻留内存。
package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// 默认证书目录（容器内路径）。
const defaultCertDir = "/certs"

// SessionBinding remains stable when startup regenerates the bcrypt salt.
func (c *Config) SessionBinding(user string) [32]byte {
	if user == c.envUser && c.envUser != "" {
		return c.envBinding
	}
	return sha256.Sum256([]byte(c.Auth.Users[user]))
}

// Config NAS 服务配置。
type Config struct {
	envUser    string
	envBinding [32]byte
	Desktop    DesktopConfig `yaml:"desktop,omitempty"`
	Server     struct {
		Listen  string `yaml:"listen"`   // HTTPS 监听地址（管理端口：前端/enroll/管理接口）
		TLSCert string `yaml:"tls_cert"` // 服务器证书（WRS 自签，供主机端口使用；管理端口在 LE 启用时被覆盖）
		TLSKey  string `yaml:"tls_key"`  // 服务器私钥
	} `yaml:"server"`
	// StateFile 主机列表持久化文件（记忆报备过的主机与其可达 IP；为空则不持久化）。
	StateFile string `yaml:"state_file,omitempty"`
	// HostListen 主机接口监听地址（报备/心跳，mTLS 强制，默认 :8444）。
	// 与管理端口分离：管理端口可换 Let's Encrypt 证书（浏览器免告警），
	// 主机端口保持 WRS 自签证书体系（主机信任锚不变）。
	HostListen string `yaml:"host_listen,omitempty"`
	// LE 管理端口证书的 Let's Encrypt 自动签发/续期（Cloudflare DNS-01）。
	LE struct {
		Enable  bool   `yaml:"enable,omitempty"`   // 启用 LE（管理端口使用 LE 证书）
		Staging bool   `yaml:"staging,omitempty"`  // 使用 LE Staging 测试环境（仅流程验证）
		Domain  string `yaml:"domain,omitempty"`   // 域名（如 nas.local）
		Email   string `yaml:"email,omitempty"`    // 注册邮箱
		CertDir string `yaml:"cert_dir,omitempty"` // 证书输出目录（默认 <CertDir>/le）
	} `yaml:"le,omitempty"`
	CA struct {
		Cert string `yaml:"cert"` // 私有 CA 证书（签发主机证书用）
		Key  string `yaml:"key"`  // 私有 CA 私钥
	} `yaml:"ca"`
	Auth struct {
		Users map[string]string `yaml:"users"` // 前端 Basic Auth：用户名 -> bcrypt 哈希
	} `yaml:"auth"`

	// 证书自动生成相关（Docker 首次启动即可用）。
	CertDir   string   `yaml:"cert_dir,omitempty"`   // 证书目录：为空路径提供默认值
	AutoCerts bool     `yaml:"auto_certs,omitempty"` // 证书文件缺失时自动生成 CA + NAS 证书
	CertHosts []string `yaml:"cert_hosts,omitempty"` // 生成证书的 DNS SAN（WRS_NAS_HOST）
	CertIPs   []string `yaml:"cert_ips,omitempty"`   // 生成证书的 IP SAN（WRS_NAS_IP）

	HostCertValidityS  int `yaml:"host_cert_validity_s,omitempty"` // 签发主机证书有效期（秒），0=默认 1 年
	WakeTimeoutS       int `yaml:"wake_timeout_s,omitempty"`       // 亮机后等待报备的超时（秒）
	PasswordTTLS       int `yaml:"password_ttl_s,omitempty"`       // 暂存密码 TTL（秒）
	HostTTLS           int `yaml:"host_ttl_s,omitempty"`           // 主机心跳 TTL（秒）
	HeartbeatIntervalS int `yaml:"heartbeat_interval_s,omitempty"` // 下发给主机的心跳间隔建议（秒）
}

// NormalizeMAC 规范化 MAC 地址（小写、去空白、统一分隔符为冒号）。
func NormalizeMAC(mac string) string {
	s := strings.ToLower(strings.TrimSpace(mac))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

// Load 加载配置：YAML 文件可选，环境变量优先。
// path 为空或文件不存在时，完全依赖 WRS_* 环境变量构建配置。
func Load(path string) (*Config, error) {
	cfg := &Config{}
	if err := cfg.loadFile(path); err != nil {
		return nil, err
	}
	if err := cfg.applyEnv(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadFile 读取 YAML 配置文件；不存在时静默跳过（由环境变量兜底）。
func (c *Config) loadFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Printf("配置文件 %s 不存在，从 WRS_* 环境变量构建配置", path)
			return nil
		}
		return fmt.Errorf("读取配置文件失败: %w", err)
	}
	if err := yaml.Unmarshal(raw, c); err != nil {
		return fmt.Errorf("解析配置文件失败: %w", err)
	}
	return nil
}

// applyEnv 用 WRS_* 环境变量覆盖配置（环境变量优先级最高）。
func (c *Config) applyEnv() error {
	setString(&c.Server.Listen, "WRS_LISTEN")
	setString(&c.HostListen, "WRS_HOST_LISTEN")
	setString(&c.StateFile, "WRS_STATE_FILE")
	setString(&c.CertDir, "WRS_CERT_DIR")
	setString(&c.Server.TLSCert, "WRS_TLS_CERT")
	setString(&c.Server.TLSKey, "WRS_TLS_KEY")
	setString(&c.CA.Cert, "WRS_CA_CERT")
	setString(&c.CA.Key, "WRS_CA_KEY")
	setList(&c.CertHosts, "WRS_NAS_HOST")
	setList(&c.CertIPs, "WRS_NAS_IP")

	setString(&c.LE.Domain, "WRS_LE_DOMAIN")
	setString(&c.LE.Email, "WRS_LE_EMAIL")
	setString(&c.LE.CertDir, "WRS_LE_CERT_DIR")
	if enabled, ok, err := envBool("WRS_LE_ENABLE"); err != nil {
		return err
	} else if ok {
		c.LE.Enable = enabled
	}
	if staging, ok, err := envBool("WRS_LE_STAGING"); err != nil {
		return err
	} else if ok {
		c.LE.Staging = staging
	}

	if enabled, ok, err := envBool("WRS_AUTO_CERTS"); err != nil {
		return err
	} else if ok {
		c.AutoCerts = enabled
	}

	ints := []struct {
		key string
		dst *int
	}{
		{"WRS_HOST_CERT_VALIDITY_S", &c.HostCertValidityS},
		{"WRS_WAKE_TIMEOUT_S", &c.WakeTimeoutS},
		{"WRS_PASSWORD_TTL_S", &c.PasswordTTLS},
		{"WRS_HOST_TTL_S", &c.HostTTLS},
		{"WRS_HEARTBEAT_INTERVAL_S", &c.HeartbeatIntervalS},
	}
	for _, it := range ints {
		if err := setInt(it.dst, it.key); err != nil {
			return err
		}
	}

	return c.applyAuthEnv()
}

// applyAuthEnv 从环境变量提供管理员账号。
// WRS_ADMIN_PASSWORD 为明文，启动时用 bcrypt 哈希（无需宿主机安装 Go）；
// WRS_ADMIN_PASSWORD_HASH 可直接提供已有的 bcrypt 哈希。二者只能选其一。
func (c *Config) applyAuthEnv() error {
	user := strings.TrimSpace(os.Getenv("WRS_ADMIN_USER"))
	if user == "" {
		user = "admin"
	}

	password, hasPassword, err := envSecret("WRS_ADMIN_PASSWORD", "WRS_ADMIN_PASSWORD_FILE")
	if err != nil {
		return err
	}
	hash, hasHash, err := envSecret("WRS_ADMIN_PASSWORD_HASH", "WRS_ADMIN_PASSWORD_HASH_FILE")
	if err != nil {
		return err
	}

	switch {
	case hasPassword && hasHash:
		return errors.New("WRS_ADMIN_PASSWORD 与 WRS_ADMIN_PASSWORD_HASH 只能设置一个")
	case !hasPassword && !hasHash:
		if strings.TrimSpace(os.Getenv("WRS_ADMIN_USER")) != "" {
			return errors.New("设置了 WRS_ADMIN_USER，但未提供 WRS_ADMIN_PASSWORD（或 WRS_ADMIN_PASSWORD_HASH）")
		}
		return nil
	}

	if c.Auth.Users == nil {
		c.Auth.Users = make(map[string]string)
	}
	if hasPassword {
		if password == "" {
			return errors.New("WRS_ADMIN_PASSWORD 不能为空")
		}
		digest, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("生成管理员密码哈希失败: %w", err)
		}
		c.envUser = user
		c.envBinding = sha256.Sum256([]byte(password))
		c.Auth.Users[user] = string(digest)
		log.Printf("已根据 WRS_ADMIN_PASSWORD 为管理员 %q 生成 bcrypt 哈希（明文不会写入磁盘）", user)
		return nil
	}

	hash = strings.TrimSpace(hash)
	if err := checkBcryptHash(hash); err != nil {
		return fmt.Errorf("WRS_ADMIN_PASSWORD_HASH 不是有效的 bcrypt 哈希: %w", err)
	}
	c.Auth.Users[user] = hash
	return nil
}

// applyDefaults 填充缺省值。证书路径为空时按 CertDir 推导，便于只用环境变量部署。
func (c *Config) applyDefaults() {
	if c.CertDir == "" {
		c.CertDir = defaultCertDir
	}
	if c.Server.Listen == "" {
		c.Server.Listen = ":8443"
	}
	if c.HostListen == "" {
		c.HostListen = ":8444"
	}
	fillPath := func(dst *string, name string) {
		if *dst == "" {
			*dst = filepath.Join(c.CertDir, name)
		}
	}
	fillPath(&c.Server.TLSCert, "nas.crt")
	fillPath(&c.Server.TLSKey, "nas.key")
	fillPath(&c.CA.Cert, "ca.crt")
	fillPath(&c.CA.Key, "ca.key")
	if c.LE.CertDir == "" {
		c.LE.CertDir = filepath.Join(c.CertDir, "le")
	}

	if c.HostCertValidityS == 0 {
		c.HostCertValidityS = 365 * 24 * 3600 // 1 年
	}
	if c.WakeTimeoutS == 0 {
		c.WakeTimeoutS = 300
	}
	if c.PasswordTTLS == 0 {
		c.PasswordTTLS = 300
	}
	if c.HostTTLS == 0 {
		c.HostTTLS = 120
	}
	if c.HeartbeatIntervalS == 0 {
		c.HeartbeatIntervalS = 60
	}
}

func (c *Config) validate() error {
	if c.Server.TLSCert == "" || c.Server.TLSKey == "" {
		return errors.New("必须配置 server.tls_cert 与 server.tls_key（或设置 WRS_TLS_CERT / WRS_TLS_KEY）")
	}
	if c.CA.Cert == "" || c.CA.Key == "" {
		return errors.New("必须配置 ca.cert 与 ca.key（签发主机证书的私有 CA，或设置 WRS_CA_CERT / WRS_CA_KEY）")
	}
	if len(c.Auth.Users) == 0 {
		return errors.New("必须配置至少一个 Basic Auth 用户：请设置 WRS_ADMIN_PASSWORD（明文，启动时自动哈希），或在 config.yaml 的 auth.users 中填写 bcrypt 哈希")
	}
	for name, hash := range c.Auth.Users {
		if err := checkBcryptHash(hash); err != nil {
			return fmt.Errorf("用户 %q 的密码不是有效的 bcrypt 哈希（%v）：请改用 WRS_ADMIN_PASSWORD 传入明文，或运行 go run scripts/hashpw.go %s 生成", name, err, name)
		}
	}
	if c.LE.Enable {
		if c.LE.Domain == "" || c.LE.Email == "" {
			return errors.New("启用 Let's Encrypt 时必须设置 WRS_LE_DOMAIN 与 WRS_LE_EMAIL")
		}
	}
	return c.validateDesktop()
}

// Marshal 输出生效配置的 YAML（供 -write-config 落盘复查；只含 bcrypt 哈希，不含明文密码）。
func (c *Config) Marshal() ([]byte, error) {
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("序列化配置失败: %w", err)
	}
	const header = "# 由 wrs-nas -write-config 生成，可直接作为 -config 文件使用。\n" +
		"# auth.users 中为 bcrypt 哈希；通过 WRS_ADMIN_PASSWORD 设置密码。\n"
	return append([]byte(header), data...), nil
}

// checkBcryptHash 校验字符串是否为 bcrypt 哈希（$2a$/$2b$/$2y$ 开头且格式合法）。
func checkBcryptHash(hash string) error {
	if hash == "" {
		return errors.New("哈希为空")
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		return fmt.Errorf("期望 bcrypt 哈希（形如 $2a$10$...）: %w", err)
	}
	return nil
}

// setString 读取非空环境变量覆盖目标字段。
func setString(dst *string, key string) {
	if v, ok := envString(key); ok {
		*dst = v
	}
}

// setInt 读取非负整数环境变量覆盖目标字段。
func setInt(dst *int, key string) error {
	v, ok := envString(key)
	if !ok {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return fmt.Errorf("%s 必须是非负整数，当前值 %q", key, v)
	}
	*dst = n
	return nil
}

// setList 读取逗号分隔的环境变量覆盖目标切片。
func setList(dst *[]string, key string) {
	v, ok := envString(key)
	if !ok {
		return
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	*dst = out
}

// envString 返回非空环境变量。
func envString(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return "", false
	}
	return v, true
}

// envBool 解析布尔环境变量（true/false/1/0/yes/no/on/off）。
func envBool(key string) (value bool, ok bool, err error) {
	v, ok := envString(key)
	if !ok {
		return false, false, nil
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "on":
		return true, true, nil
	case "no", "off":
		return false, true, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, true, fmt.Errorf("%s 必须是 true/false/1/0/yes/no，当前值 %q", key, v)
	}
	return b, true, nil
}

// envSecret 读取敏感配置：既支持直接环境变量，也支持 *_FILE（Docker secret / 文件挂载）。
// 环境变量存在但为空视为“已设置但为空”，交由调用方报错，避免用户误以为已生效。
func envSecret(key, fileKey string) (string, bool, error) {
	value, hasValue := os.LookupEnv(key)
	path, hasPath := os.LookupEnv(fileKey)
	if hasPath && strings.TrimSpace(path) == "" {
		hasPath = false
	}
	if hasValue && hasPath {
		return "", false, fmt.Errorf("%s 与 %s 只能设置一个", key, fileKey)
	}
	if hasPath {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", false, fmt.Errorf("读取 %s 指向的文件失败: %w", fileKey, err)
		}
		return strings.TrimRight(string(raw), "\r\n"), true, nil
	}
	if hasValue {
		return value, true, nil
	}
	return "", false, nil
}

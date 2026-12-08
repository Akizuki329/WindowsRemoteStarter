// Package registry 维护 NAS 内存中的主机注册表。
// 主机信息完全来自主机反向报备（开机后主动注册），动态建档、驻留内存，NAS 重启即清空。
package registry

import (
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"wrs-nas/internal/config"
)

// State 主机在线状态。
type State string

const (
	// StatePendingOnline 已发送亮机命令，等待主机报备。
	StatePendingOnline State = "pending_online"
	// StateOnline 主机已报备且心跳正常。
	StateOnline State = "online"
	// StateOffline 主机离线。
	StateOffline State = "offline"
)

// 注册校验错误。
var (
	ErrUnknownHost = errors.New("主机尚未报备")
)

// PersistedEntry 持久化的主机记录（仅非敏感信息：显示与反向下发选路用）。
type DesktopEndpoint struct {
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"`
}

type PersistedEntry struct {
	Desktop     DesktopEndpoint `json:"desktop,omitzero"`
	PublicKey   string          `json:"public_key,omitempty"`
	MAC         string          `json:"mac"`
	Hostname    string          `json:"hostname"`
	OSInfo      string          `json:"os"`
	IPs         []string        `json:"ips"`
	ListenPort  int             `json:"listen_port"`
	PreferredIP string          `json:"preferred_ip"`
	LastSeen    time.Time       `json:"last_seen"`
}

// Event 主机最近一次状态事件。
type Event struct {
	Type string    `json:"type"`
	Time time.Time `json:"time"`
}

// RegisterRequest 主机报备负载（全部来自主机注册请求）。
type RegisterRequest struct {
	Desktop DesktopEndpoint `json:"-"`
	Host    HostInfo        `json:"host"`
	Network NetworkInfo     `json:"network"`
}

// HostInfo 主机硬件/系统信息。
type HostInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	CPU      string `json:"cpu"`
	MemoryGB int    `json:"memory_gb"`
}

// NetworkInfo 主机网络信息。
type NetworkInfo struct {
	IPs        []string `json:"ips"`
	ListenPort int      `json:"listen_port"`
}

// Entry 一台主机的运行时信息（全部来自报备）。
type Entry struct {
	desktop     DesktopEndpoint
	publicKey   string
	mu          sync.RWMutex
	MAC         string // 规范化 MAC（= 客户端证书 CN）
	State       State
	Hostname    string
	OSInfo      string
	IPs         []string
	ListenPort  int
	preferredIP string // 探测确认可达的 IP（反向下发优先使用）
	LastSeen    time.Time
	LastEvent   Event
}

// HostView 对外输出快照。
type HostView struct {
	MAC       string    `json:"mac"`
	Name      string    `json:"name"` // 显示名 = 主机上报的 hostname
	State     string    `json:"state"`
	Hostname  string    `json:"hostname"`
	OS        string    `json:"os"`
	IPs       []string  `json:"ips"`
	LastSeen  time.Time `json:"last_seen"`
	LastEvent Event     `json:"last_event"`
}

// Registry 主机注册表（内存）。
type Registry struct {
	mu      sync.RWMutex
	entries map[string]*Entry
}

// New 创建空注册表（主机由报备动态建档）。
func New() *Registry {
	return &Registry{entries: make(map[string]*Entry)}
}

// Get 按 MAC 查找条目。
func (r *Registry) Get(mac string) *Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.entries[config.NormalizeMAC(mac)]
}

func (e *Entry) IdentityKey() string {
	if e == nil {
		return ""
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.publicKey
}

// Bind is called under the API identity lock after checking the existing binding.
func (r *Registry) Bind(mac, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[mac]
	if e == nil {
		e = &Entry{MAC: mac, State: StateOffline}
		r.entries[mac] = e
	}
	e.mu.Lock()
	e.publicKey = key
	e.mu.Unlock()
}

// desktopAddress selects a private address on the adapter reported by the
// authenticated host. A proxy or NAT peer may be absent from that adapter.
func desktopAddress(ips []string, hint string) string {
	peer, _ := netip.ParseAddr(hint)
	peer = peer.Unmap()
	var first netip.Addr
	for _, raw := range ips {
		addr, err := netip.ParseAddr(raw)
		addr = addr.Unmap()
		if err != nil || !addr.IsPrivate() || addr.Zone() != "" {
			continue
		}
		if addr == peer {
			return addr.String()
		}
		if !first.IsValid() {
			first = addr
		}
	}
	if first.IsValid() {
		return first.String()
	}
	if len(ips) == 0 && peer.IsPrivate() && peer.Zone() == "" {
		return peer.String()
	}
	return ""
}

// Register 主机报备：首次见到动态建档，之后更新信息并置为在线。
func (r *Registry) Register(mac string, req RegisterRequest) error {
	mac = config.NormalizeMAC(mac)
	r.mu.Lock()
	e, ok := r.entries[mac]
	if !ok {
		e = &Entry{MAC: mac}
		r.entries[mac] = e
	}
	r.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	e.desktop = req.Desktop
	e.desktop.Address = desktopAddress(req.Network.IPs, req.Desktop.Address)
	e.Hostname = req.Host.Hostname
	e.OSInfo = req.Host.OS
	if req.Host.Arch != "" {
		e.OSInfo += " " + req.Host.Arch
	}
	e.IPs = append([]string(nil), req.Network.IPs...)
	e.ListenPort = req.Network.ListenPort
	e.State = StateOnline
	e.LastSeen = time.Now()
	e.LastEvent = Event{Type: "registered", Time: e.LastSeen}
	return nil
}

// Remove 删除主机记录；不存在返回 false。
func (r *Registry) Remove(mac string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	mac = config.NormalizeMAC(mac)
	if _, ok := r.entries[mac]; !ok {
		return false
	}
	delete(r.entries, mac)
	return true
}

// MarkOffline 主动标记离线（探测失败/关机确认时调用）。
func (r *Registry) MarkOffline(mac string) error {
	e := r.Get(mac)
	if e == nil {
		return ErrUnknownHost
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.State = StateOffline
	e.LastEvent = Event{Type: "probe_failed", Time: time.Now()}
	return nil
}

// Heartbeat 心跳：更新 LastSeen，非在线状态转在线。
func (r *Registry) Heartbeat(mac string) error {
	e := r.Get(mac)
	if e == nil {
		return ErrUnknownHost
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if e.State != StateOnline {
		e.State = StateOnline
		e.LastEvent = Event{Type: "online", Time: now}
	}
	e.LastSeen = now
	return nil
}

// SetPendingOnline 亮机命令发出后置为待机状态（MAC 未报备过也可标记，便于前端观察唤醒进度）。
func (r *Registry) SetPendingOnline(mac string) error {
	mac = config.NormalizeMAC(mac)
	r.mu.Lock()
	e, ok := r.entries[mac]
	if !ok {
		e = &Entry{MAC: mac}
		r.entries[mac] = e
	}
	r.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	e.State = StatePendingOnline
	e.LastSeen = time.Now()
	e.LastEvent = Event{Type: "wake_sent", Time: e.LastSeen}
	return nil
}

// SweepExpired 扫描维护：心跳超时置离线；亮机等待超时置离线。
func (r *Registry) SweepExpired(hostTTL, wakeTimeout time.Duration, now time.Time) {
	r.mu.RLock()
	list := make([]*Entry, 0, len(r.entries))
	for _, e := range r.entries {
		list = append(list, e)
	}
	r.mu.RUnlock()

	for _, e := range list {
		e.mu.Lock()
		switch e.State {
		case StateOnline:
			if now.Sub(e.LastSeen) > hostTTL {
				e.State = StateOffline
				e.LastEvent = Event{Type: "offline_timeout", Time: now}
			}
		case StatePendingOnline:
			if now.Sub(e.LastSeen) > wakeTimeout {
				e.State = StateOffline
				e.LastEvent = Event{Type: "wake_timeout", Time: now}
			}
		}
		e.mu.Unlock()
	}
}

// Snapshot 导出持久化快照（全部主机，含离线）。
func (r *Registry) Snapshot() []PersistedEntry {
	r.mu.RLock()
	list := make([]*Entry, 0, len(r.entries))
	for _, e := range r.entries {
		list = append(list, e)
	}
	r.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool { return list[i].MAC < list[j].MAC })
	out := make([]PersistedEntry, 0, len(list))
	for _, e := range list {
		e.mu.RLock()
		out = append(out, PersistedEntry{
			MAC:         e.MAC,
			PublicKey:   e.publicKey,
			Desktop:     e.desktop,
			Hostname:    e.Hostname,
			OSInfo:      e.OSInfo,
			IPs:         append([]string(nil), e.IPs...),
			ListenPort:  e.ListenPort,
			PreferredIP: e.preferredIP,
			LastSeen:    e.LastSeen,
		})
		e.mu.RUnlock()
	}
	return out
}

// Restore 从持久化快照恢复主机记录（全部置为离线；报备/心跳后自动转在线）。
func (r *Registry) Restore(list []PersistedEntry) {
	now := time.Now()
	for _, p := range list {
		mac := config.NormalizeMAC(p.MAC)
		if mac == "" {
			continue
		}
		r.mu.Lock()
		if _, exists := r.entries[mac]; exists {
			r.mu.Unlock()
			continue
		}
		p.Desktop.Address = desktopAddress(p.IPs, p.Desktop.Address)
		e := &Entry{
			MAC:         mac,
			publicKey:   p.PublicKey,
			desktop:     p.Desktop,
			State:       StateOffline,
			Hostname:    p.Hostname,
			OSInfo:      p.OSInfo,
			IPs:         append([]string(nil), p.IPs...),
			ListenPort:  p.ListenPort,
			preferredIP: p.PreferredIP,
			LastSeen:    p.LastSeen,
			LastEvent:   Event{Type: "restored", Time: now},
		}
		r.entries[mac] = e
		r.mu.Unlock()
	}
}

// View 生成主机列表快照（按 MAC 排序）。
func (r *Registry) View() []HostView {
	r.mu.RLock()
	list := make([]*Entry, 0, len(r.entries))
	for _, e := range r.entries {
		list = append(list, e)
	}
	r.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool { return list[i].MAC < list[j].MAC })
	out := make([]HostView, 0, len(list))
	for _, e := range list {
		out = append(out, e.Snapshot())
	}
	return out
}

// Online 是否在线。
func (e *Entry) Online() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.State == StateOnline
}

// ListenAddr 返回反向下发地址（首个 IP:ListenPort）；非在线或无地址返回 false。
// 兼容旧调用方：等价于 ListenAddrs()[0]。
func (e *Entry) ListenAddr() (string, bool) {
	addrs := e.ListenAddrs()
	if len(addrs) == 0 {
		return "", false
	}
	return addrs[0], true
}

// ListenAddrs 返回全部候选下发地址（首选可达 IP 排最前），按尝试顺序排列。
// 主机可能上报多个网卡 IP（含虚拟网卡），调用方应依次 fallback 尝试。
func (e *Entry) ListenAddrs() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.State != StateOnline || e.ListenPort <= 0 {
		return nil
	}
	ips := append([]string(nil), e.IPs...)
	out := make([]string, 0, len(ips))
	// 首选 IP 排最前
	if e.preferredIP != "" {
		out = append(out, net.JoinHostPort(e.preferredIP, strconv.Itoa(e.ListenPort)))
		for _, ip := range ips {
			if ip != e.preferredIP {
				out = append(out, net.JoinHostPort(ip, strconv.Itoa(e.ListenPort)))
			}
		}
		return out
	}
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip, strconv.Itoa(e.ListenPort)))
	}
	return out
}

// ListenPortValue 返回监听端口。
func (e *Entry) ListenPortValue() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ListenPort
}

// PreferredIPValue 返回记忆的可达 IP（空串表示无记忆）。
func (e *Entry) PreferredIPValue() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.preferredIP
}

// SetPreferredIP 记录探测确认可达的 IP（反向下发优先使用）。
func (e *Entry) SetPreferredIP(ip string) {
	if ip == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.preferredIP = ip
}

// Snapshot 返回条目快照。
func (e *Entry) Snapshot() HostView {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return HostView{
		MAC:       e.MAC,
		Name:      e.Hostname,
		State:     string(e.State),
		Hostname:  e.Hostname,
		OS:        e.OSInfo,
		IPs:       append([]string(nil), e.IPs...),
		LastSeen:  e.LastSeen,
		LastEvent: e.LastEvent,
	}
}

func (e *Entry) DesktopEndpoint() DesktopEndpoint {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.desktop
}

// Package enrollment 管理主机证书申请的审批队列（内存驻留）。
// 主机首次开机提交 CSR 申请，前端批准后 NAS 签发证书下发；
// 此后主机凭证书直接 mTLS 注册，不再需要审批。
package enrollment

import (
	"bytes"
	"fmt"
	"sync"
	"time"
)

// State 审批状态。
type State string

const (
	StatePending  State = "pending"
	StateApproved State = "approved"
	StateRejected State = "rejected"
)

// Result 审批结果（经 ResultCh 通知等待中的申请长连接）。
type Result struct {
	Approved bool
	CertPEM  []byte
	CAPEM    []byte
}

// Enrollment 一条证书申请。
type Enrollment struct {
	MAC       string
	Hostname  string
	CSR       []byte
	IPs       []string // 主机上报的 IP（CSR 未携带 IP SAN 时作为签发兜底）
	State     State
	CertPEM   []byte
	CAPEM     []byte
	ResultCh  chan Result
	CreatedAt time.Time
}

// View 前端展示快照。
type View struct {
	MAC       string    `json:"mac"`
	Hostname  string    `json:"hostname"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

// Manager 审批队列。
type Manager struct {
	mu sync.Mutex
	m  map[string]*Enrollment
}

// New 创建审批队列。
func New() *Manager {
	return &Manager{m: make(map[string]*Enrollment)}
}

// Submit 提交（或幂等重试）证书申请。
// - 已有 pending 申请：复用原记录（主机 3s 重试不重复排队）
// - 已有 approved 且 CSR 完全一致：复用（主机重试时幂等直接取回证书）
// - CSR 变化（如新密钥重新申请）或已拒绝：新建记录，重新走审批
func (m *Manager) Submit(mac, hostname string, csr []byte, ips []string) *Enrollment {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[mac]; ok {
		if e.State == StatePending {
			return e
		}
		if e.State == StateApproved && bytes.Equal(e.CSR, csr) {
			return e
		}
	}
	e := &Enrollment{
		MAC:       mac,
		Hostname:  hostname,
		CSR:       csr,
		IPs:       append([]string(nil), ips...),
		State:     StatePending,
		ResultCh:  make(chan Result, 1),
		CreatedAt: time.Now(),
	}
	m.m[mac] = e
	return e
}

// Approve 批准：记录签发结果并唤醒等待中的长连接。
func (m *Manager) Approve(mac string, certPEM, caPEM []byte) (*Enrollment, error) {
	m.mu.Lock()
	e, ok := m.m[mac]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("申请不存在")
	}
	e.State = StateApproved
	e.CertPEM = certPEM
	e.CAPEM = caPEM
	m.mu.Unlock()
	select {
	case e.ResultCh <- Result{Approved: true, CertPEM: certPEM, CAPEM: caPEM}:
	default:
	}
	return e, nil
}

// Reject 拒绝申请。
func (m *Manager) Reject(mac string) error {
	m.mu.Lock()
	e, ok := m.m[mac]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("申请不存在")
	}
	e.State = StateRejected
	m.mu.Unlock()
	select {
	case e.ResultCh <- Result{Approved: false}:
	default:
	}
	return nil
}

// Get 查询申请记录。
func (m *Manager) Get(mac string) *Enrollment {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.m[mac]
}

// StateOf 查询申请状态（无记录返回空串）。
func (m *Manager) StateOf(mac string) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[mac]; ok {
		return e.State
	}
	return ""
}

// CertOf 返回已批准申请签发的证书与 CA（未批准返回 ok=false）。
func (m *Manager) CertOf(mac string) (certPEM, caPEM []byte, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, exists := m.m[mac]
	if !exists || e.State != StateApproved {
		return nil, nil, false
	}
	return e.CertPEM, e.CAPEM, true
}

// List 生成待处理/已处理快照（按创建时间排序）。
func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]View, 0, len(m.m))
	for _, e := range m.m {
		out = append(out, View{MAC: e.MAC, Hostname: e.Hostname, State: string(e.State), CreatedAt: e.CreatedAt})
	}
	return out
}

// Sweep 清理超过 maxAge 的 approved/rejected 记录（approved 保留窗口内可幂等重取证书）。
// pending 记录不清理（等待人工审批）。
func (m *Manager) Sweep(maxAge time.Duration, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, e := range m.m {
		if e.State != StatePending && now.Sub(e.CreatedAt) > maxAge {
			delete(m.m, mac)
		}
	}
}

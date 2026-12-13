// Package passwordq 在内存中暂存待下发的密码（主机离线时），TTL 过期自动销毁。
package passwordq

import (
	"sync"
	"time"

	"wrs-nas/internal/secure"
)

// Pending 一条待下发密码。
type Pending struct {
	CmdID    string
	Username string
	Password []byte
	ExpireAt time.Time
}

// Queue 密码暂存队列（按 MAC 键）。
type Queue struct {
	mu  sync.Mutex
	m   map[string]*Pending
	ttl time.Duration
}

// New 创建队列，ttl 为默认暂存有效期。
func New(ttl time.Duration) *Queue {
	return &Queue{m: make(map[string]*Pending), ttl: ttl}
}

// Set 暂存密码；覆盖旧值时旧密码立即清零。返回条目（可再调整 ExpireAt）。
func (q *Queue) Set(mac, cmdID, username string, password []byte) *Pending {
	return q.SetUntil(mac, cmdID, username, password, time.Now().Add(q.ttl))
}

func (q *Queue) SetUntil(mac, cmdID, username string, password []byte, until time.Time) *Pending {
	q.mu.Lock()
	defer q.mu.Unlock()
	if old, ok := q.m[mac]; ok {
		secure.WipeBytes(old.Password)
	}
	p := &Pending{
		CmdID:    cmdID,
		Username: username,
		Password: password,
		ExpireAt: until,
	}
	q.m[mac] = p
	return p
}

// Delete 删除并清零指定主机的暂存密码（删除主机时配套调用）。
func (q *Queue) Delete(mac string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if p, ok := q.m[mac]; ok {
		secure.WipeBytes(p.Password)
		delete(q.m, mac)
	}
}

// Take 取出并删除。
func (q *Queue) Take(mac string) *Pending {
	q.mu.Lock()
	defer q.mu.Unlock()
	p, ok := q.m[mac]
	if !ok {
		return nil
	}
	delete(q.m, mac)
	return p
}

// Cleanup 清除过期项（密码清零），返回被销毁的 CmdID 列表。
func (q *Queue) Cleanup(now time.Time) []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	var expired []string
	for mac, p := range q.m {
		if now.After(p.ExpireAt) {
			secure.WipeBytes(p.Password)
			delete(q.m, mac)
			expired = append(expired, p.CmdID)
		}
	}
	return expired
}
func (q *Queue) Has(mac string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.m[mac] != nil
}

package registry

import (
	"errors"
	"testing"
	"time"
)

func testRegisterReq() RegisterRequest {
	return RegisterRequest{
		Host:    HostInfo{Hostname: "PC1", OS: "Windows 11", Arch: "x64", CPU: "i7", MemoryGB: 32},
		Network: NetworkInfo{IPs: []string{"192.168.1.50"}, ListenPort: 15888},
	}
}

func TestRegisterDynamicEnroll(t *testing.T) {
	r := New()
	if len(r.View()) != 0 {
		t.Fatal("初始注册表应为空（无预注册）")
	}
	if err := r.Register("AA-BB-CC-DD-EE-FF", testRegisterReq()); err != nil {
		t.Fatal(err)
	}
	e := r.Get("aa:bb:cc:dd:ee:ff")
	if e == nil || !e.Online() {
		t.Fatal("报备后应在线")
	}
	addr, ok := e.ListenAddr()
	if !ok || addr != "192.168.1.50:15888" {
		t.Fatalf("下发地址 = %q, ok=%v", addr, ok)
	}
	if got := e.Snapshot().Hostname; got != "PC1" {
		t.Fatalf("主机名 = %q", got)
	}
}

func TestRegisterUpdatesInfo(t *testing.T) {
	r := New()
	if err := r.Register("aa:bb:cc:dd:ee:ff", testRegisterReq()); err != nil {
		t.Fatal(err)
	}
	req2 := testRegisterReq()
	req2.Host.Hostname = "PC1-NEW"
	req2.Network.IPs = []string{"192.168.1.99"}
	if err := r.Register("aa:bb:cc:dd:ee:ff", req2); err != nil {
		t.Fatal(err)
	}
	if got := r.Get("aa:bb:cc:dd:ee:ff").Snapshot().Hostname; got != "PC1-NEW" {
		t.Fatalf("报备应更新信息，得到 %q", got)
	}
	if got := r.Get("aa:bb:cc:dd:ee:ff").Snapshot().IPs; len(got) != 1 || got[0] != "192.168.1.99" {
		t.Fatalf("IP 应更新，得到 %q", got)
	}
}

func TestHeartbeatUnknownHost(t *testing.T) {
	r := New()
	if err := r.Heartbeat("aa:bb:cc:dd:ee:ff"); !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("未报备主机心跳应报错，得到 %v", err)
	}
}

func TestHeartbeatKeepsOnline(t *testing.T) {
	r := New()
	if err := r.Register("aa:bb:cc:dd:ee:ff", testRegisterReq()); err != nil {
		t.Fatal(err)
	}
	if err := r.Heartbeat("aa:bb:cc:dd:ee:ff"); err != nil {
		t.Fatal(err)
	}
	if !r.Get("aa:bb:cc:dd:ee:ff").Online() {
		t.Fatal("心跳后应保持在线")
	}
}

func TestSweepExpiredOffline(t *testing.T) {
	r := New()
	if err := r.Register("aa:bb:cc:dd:ee:ff", testRegisterReq()); err != nil {
		t.Fatal(err)
	}
	r.SweepExpired(time.Minute, 5*time.Minute, time.Now().Add(3*time.Minute))
	if r.Get("aa:bb:cc:dd:ee:ff").Online() {
		t.Fatal("心跳超时应离线")
	}
}

func TestPendingOnlineTimeout(t *testing.T) {
	r := New()
	if err := r.SetPendingOnline("aa:bb:cc:dd:ee:ff"); err != nil {
		t.Fatal(err)
	}
	r.SweepExpired(time.Minute, 5*time.Minute, time.Now().Add(6*time.Minute))
	if r.Get("aa:bb:cc:dd:ee:ff").Online() {
		t.Fatal("亮机等待超时应离线")
	}
}

func TestWakeBeforeEnrollCreatesEntry(t *testing.T) {
	r := New()
	if err := r.SetPendingOnline("aa:bb:cc:dd:ee:ff"); err != nil {
		t.Fatal(err)
	}
	v := r.View()
	if len(v) != 1 || v[0].State != "pending_online" {
		t.Fatalf("亮机未报备主机应出现在列表: %+v", v)
	}
}

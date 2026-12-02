package enrollment

import (
	"testing"
	"time"
)

func TestSubmitApproveAndWait(t *testing.T) {
	m := New()
	e := m.Submit("aa:bb:cc:dd:ee:ff", "PC1", []byte("csr"), []string{"192.168.1.50"})
	if _, err := m.Approve("aa:bb:cc:dd:ee:ff", []byte("cert"), []byte("ca")); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-e.ResultCh:
		if !res.Approved || string(res.CertPEM) != "cert" {
			t.Fatalf("结果不符: %+v", res)
		}
	case <-time.After(time.Second):
		t.Fatal("未收到审批结果")
	}
}

func TestSubmitIdempotentWhilePending(t *testing.T) {
	m := New()
	e1 := m.Submit("mac1", "PC1", []byte("csr1"), nil)
	e2 := m.Submit("mac1", "PC1", []byte("csr2"), nil)
	if e1 != e2 {
		t.Fatal("pending 期间重复提交应复用同一申请")
	}
}

func TestSubmitIdempotentAfterApprove(t *testing.T) {
	m := New()
	e1 := m.Submit("mac1", "PC1", []byte("csr1"), nil)
	if _, err := m.Approve("mac1", []byte("cert"), []byte("ca")); err != nil {
		t.Fatal(err)
	}
	// 相同 CSR 重试：幂等复用（主机重试取回证书）
	e2 := m.Submit("mac1", "PC1", []byte("csr1"), nil)
	if e1 != e2 {
		t.Fatal("相同 CSR 重试应复用（幂等取回证书）")
	}
	// 不同 CSR（如新密钥重新申请）：新建记录重新审批
	e3 := m.Submit("mac1", "PC1", []byte("csr2"), nil)
	if e3 == e1 {
		t.Fatal("CSR 变化应新建申请记录")
	}
	if e3.State != StatePending {
		t.Fatalf("新记录应为 pending，得到 %s", e3.State)
	}
}

func TestRejectThenResubmitCreatesNew(t *testing.T) {
	m := New()
	e1 := m.Submit("mac1", "PC1", nil, nil)
	if err := m.Reject("mac1"); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-e1.ResultCh:
		if res.Approved {
			t.Fatal("拒绝结果应为 Approved=false")
		}
	case <-time.After(time.Second):
		t.Fatal("未收到拒绝结果")
	}
	e2 := m.Submit("mac1", "PC1", nil, nil)
	if e1 == e2 {
		t.Fatal("拒绝后重新申请应新建记录")
	}
}

func TestSweep(t *testing.T) {
	m := New()
	e1 := m.Submit("mac1", "P1", nil, nil)
	if _, err := m.Approve("mac1", nil, nil); err != nil {
		t.Fatal(err)
	}
	e2 := m.Submit("mac2", "P2", nil, nil)
	if err := m.Reject("mac2"); err != nil {
		t.Fatal(err)
	}
	m.Submit("mac3", "P3", nil, nil) // pending 不清理
	_ = e1
	_ = e2
	m.Sweep(time.Hour, time.Now().Add(2*time.Hour))
	if got := m.List(); len(got) != 1 || got[0].MAC != "mac3" {
		t.Fatalf("Sweep 后应仅剩 pending: %+v", got)
	}
}

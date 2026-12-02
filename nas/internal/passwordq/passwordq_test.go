package passwordq

import (
	"bytes"
	"testing"
	"time"
)

func TestSetTake(t *testing.T) {
	q := New(time.Minute)
	p := q.Set("mac1", "cmd-1", "user", []byte("secret"))
	if p.CmdID != "cmd-1" {
		t.Fatal("CmdID 错误")
	}
	got := q.Take("mac1")
	if got == nil || !bytes.Equal(got.Password, []byte("secret")) {
		t.Fatal("Take 失败")
	}
	if q.Take("mac1") != nil {
		t.Fatal("重复 Take 应为 nil")
	}
}

func TestSetOverwritesAndWipesOld(t *testing.T) {
	q := New(time.Minute)
	old := q.Set("mac1", "cmd-1", "u", []byte("old-secret"))
	q.Set("mac1", "cmd-2", "u", []byte("new"))
	zero := make([]byte, len("old-secret"))
	if !bytes.Equal(old.Password, zero) {
		t.Fatal("旧密码应被清零")
	}
}

func TestCleanupExpired(t *testing.T) {
	q := New(time.Minute)
	p1 := q.Set("mac1", "cmd-1", "u", []byte("p1"))
	p1.ExpireAt = time.Now().Add(-time.Second) // 已过期
	p2 := q.Set("mac2", "cmd-2", "u", []byte("p2"))
	p2.ExpireAt = time.Now().Add(2 * time.Minute) // 未过期

	expired := q.Cleanup(time.Now())
	if len(expired) != 1 || expired[0] != "cmd-1" {
		t.Fatalf("expired = %v", expired)
	}
	if q.Take("mac2") == nil {
		t.Fatal("mac2 不应被清理")
	}
}

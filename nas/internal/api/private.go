package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type session struct {
	User    string
	Binding [32]byte
	Until   time.Time
}
type credential struct{ Key, User, Pass string }
type privateData struct {
	Sessions    map[string]session
	Credentials map[string]credential
	Tasks       map[string]task
}
type privateStore struct {
	sync.Mutex
	privateData
	path     string
	seal     cipher.AEAD
	attempts map[string]string
	busy     map[string]bool
}

func openStore(state, tlsKey string) (*privateStore, error) {
	p := &privateStore{privateData: privateData{map[string]session{}, map[string]credential{}, map[string]task{}}, attempts: map[string]string{}, busy: map[string]bool{}}
	if state == "" {
		return p, nil
	}
	p.path = state + ".private"
	raw, err := os.ReadFile(p.path)
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return nil, err
	}
	keyPath := filepath.Join(filepath.Dir(tlsKey), "wrs-private.key")
	key, err := os.ReadFile(keyPath)
	if fresh && errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		rand.Read(key)
		f, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(key)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	} else if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	p.seal, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if !fresh {
		data, err := p.seal.Open(nil, nil, raw, nil)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &p.privateData); err != nil {
			return nil, err
		}
		for id, t := range p.Tasks {
			if t.Kind == "" {
				t.Kind = taskHook
				p.Tasks[id] = t
			}
			if t.Result == pending {
				t.Result = "服务重启，结果未知"
				p.Tasks[id] = t
			}
		}
	}
	return p, nil
}

// Caller holds the lock. Publish changes only after a successful atomic write.
func (p *privateStore) change(fn func(*privateData)) error {
	d := privateData{maps.Clone(p.Sessions), maps.Clone(p.Credentials), maps.Clone(p.Tasks)}
	fn(&d)
	if p.path != "" {
		raw, err := json.Marshal(d)
		if err != nil {
			return err
		}
		if err = atomicSave(p.path, p.seal.Seal(nil, nil, raw, nil)); err != nil {
			return err
		}
	}
	p.privateData = d
	return nil
}

const cookieName = "__Host-wrs"

func tokenID(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
func cookieID(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil {
		return tokenID(c.Value)
	}
	return ""
}
func (s *Server) sessionUser(r *http.Request) string {
	if s.store == nil {
		return ""
	}
	s.store.Lock()
	v := s.store.Sessions[cookieID(r)]
	s.store.Unlock()
	if time.Now().Before(v.Until) && s.cfg.Auth.Users[v.User] != "" && v.Binding == s.cfg.SessionBinding(v.User) {
		return v.User
	}
	return ""
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username, Password string
		Remember           bool
	}
	if r.Header.Get("X-WRS") != "1" || decodeBody(r, &in) != nil || bcrypt.CompareHashAndPassword([]byte(s.cfg.Auth.Users[in.Username]), []byte(in.Password)) != nil {
		writeErr(w, 401, codeBadParam, "用户名或密码错误")
		return
	}
	ttl := 12 * time.Hour
	token := rand.Text()
	c := http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	if in.Remember {
		ttl = 30 * 24 * time.Hour
		c.MaxAge = int(ttl.Seconds())
	}
	p := s.store
	p.Lock()
	defer p.Unlock()
	err := p.change(func(d *privateData) {
		delete(d.Sessions, cookieID(r))
		for k, v := range d.Sessions {
			if !time.Now().Before(v.Until) {
				delete(d.Sessions, k)
			}
		}
		d.Sessions[tokenID(token)] = session{in.Username, s.cfg.SessionBinding(in.Username), time.Now().Add(ttl)}
	})
	if err != nil {
		writeErr(w, 500, codeBadParam, "无法保存会话")
		return
	}
	http.SetCookie(w, &c)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-WRS") != "1" {
		writeErr(w, 403, codeBadParam, "无效请求")
		return
	}
	p := s.store
	p.Lock()
	defer p.Unlock()
	id := cookieID(r)
	if _, ok := p.Sessions[id]; ok {
		if p.change(func(d *privateData) { delete(d.Sessions, id) }) != nil {
			writeErr(w, 500, codeBadParam, "退出失败")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

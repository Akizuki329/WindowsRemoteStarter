package desktop

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type DialContext func(context.Context, string, string) (net.Conn, error)

// Relay owns both transports until the session is cancelled or either end closes.
func Relay(ctx context.Context, ws *websocket.Conn, dial DialContext, id, host, pin string, cred *Credentials, width, height int, handshakeDone, firstSync func()) error {
	defer ws.Close()
	defer func() { *cred = Credentials{} }()
	if err := verifyIdentity(ctx, dial, host, pin); err != nil {
		return err
	}
	upstream, err := dial(ctx, "tcp", "127.0.0.1:4822")
	if err != nil {
		return errors.New("gateway_unavailable")
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close(); ws.Close() })
	defer stop()
	upstream.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(upstream)
	err = handshake(r, upstream, host, pin, *cred, width, height)
	*cred = Credentials{}
	if err != nil {
		return err
	}
	handshakeDone()
	upstream.SetDeadline(time.Time{})
	var mu sync.Mutex
	send := func(f []string) error {
		mu.Lock()
		defer mu.Unlock()
		ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteMessage(websocket.TextMessage, []byte(instruction(f...)))
	}
	if err := send([]string{"", id}); err != nil {
		return err
	}
	ws.SetReadLimit(maxInstruction)
	// Closing either transport releases the opposite pump, including a blocked write.
	done := make(chan struct{})
	go func() {
		defer close(done)
		clientPump(ws, upstream, send, firstSync)
		upstream.Close()
	}()
	defer func() {
		ws.Close()
		upstream.Close()
		<-done
	}()
	for {
		f, err := readInstruction(r)
		if err != nil {
			return err
		}
		if f[0] == "error" {
			return upstreamError(f)
		}
		if err := send(f); err != nil {
			return err
		}
	}
}

func clientPump(ws *websocket.Conn, upstream net.Conn, send func([]string) error, firstSync func()) error {
	var once sync.Once
	for {
		ws.SetReadDeadline(time.Now().Add(45 * time.Second))
		kind, data, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		if kind != websocket.TextMessage {
			return errProtocol
		}
		r := bufio.NewReader(strings.NewReader(string(data)))
		for {
			if _, err := r.Peek(1); err == io.EOF {
				break
			} else if err != nil {
				return err
			}
			f, err := readInstruction(r)
			if err != nil {
				return err
			}
			switch f[0] {
			case "":
				if len(f) != 3 || f[1] != "ping" {
					return errProtocol
				}
				if err := send(f); err != nil {
					return err
				}
				continue
			case "sync":
				once.Do(firstSync)
			case "clipboard":
				if len(f) != 3 || f[2] != "text/plain" {
					return errProtocol
				}
			case "mouse", "key", "ack", "blob", "end", "disconnect", "nop", "touch":
			default:
				return errProtocol
			}
			upstream.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(upstream, instruction(f...)); err != nil {
				return err
			}
		}
	}
}

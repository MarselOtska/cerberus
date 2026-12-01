package reason

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

// An http base URL may only reach a loopback address, whatever the resolver
// answers for its host: the check is on the address the dialer connects to.
func TestHTTPDialsLoopbackOnly(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	dial := func(rawURL, addr string) error {
		c := newClient("m", rawURL, nil)

		tr, ok := c.http.Transport.(*http.Transport)
		if !ok || tr.DialContext == nil {
			t.Fatalf("transport %T has no dialer", c.http.Transport)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()

		conn, err := tr.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
		}

		return err
	}

	for _, addr := range []string{"192.0.2.1:80", "[2001:db8::1]:80", "10.0.0.1:11434"} {
		if err := dial("http://localhost:11434/v1/chat/completions", addr); !errors.Is(err, errNotLoopback) {
			t.Errorf("dial %s from an http client = %v, want errNotLoopback", addr, err)
		}
	}

	if err := dial("http://localhost:11434/v1/chat/completions", ln.Addr().String()); err != nil {
		t.Errorf("dial loopback %s = %v", ln.Addr(), err)
	}
}

func TestLoopbackOnly(t *testing.T) {
	t.Parallel()

	for addr, want := range map[string]bool{
		"127.0.0.1:80": true, "127.0.0.2:80": true, "[::1]:80": true, "[::ffff:127.0.0.1]:80": true,
		"192.0.2.1:80": false, "[2001:db8::1]:80": false, "0.0.0.0:80": false, "localhost:80": false, "127.0.0.1": false,
	} {
		if got := loopbackOnly("tcp", addr, nil) == nil; got != want {
			t.Errorf("loopbackOnly(%q) allows = %v, want %v", addr, got, want)
		}
	}
}

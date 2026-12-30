package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/renothingg/redns/internal/stats"
)

func TestDialFamilyDelay(t *testing.T) {
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	for _, tc := range []struct {
		name     string
		a, aaaa  time.Duration
		stallTCP bool
		wantIP   netip.Addr
		wantTime time.Duration
	}{
		{"slow AAAA", 0, time.Second, false, v4, 0},
		{"slow A", time.Second, 0, false, v6, resolutionDelay},
		{"prefer IPv4", time.Millisecond, 0, false, v4, time.Millisecond},
		{"stalled IPv4", 0, 0, true, v6, attemptDelay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := New(Options{IPv6Egress: true, LookupFamily: func(ctx context.Context, host string, ipv6 bool) ([]netip.Addr, error) {
					ip, delay := v4, tc.a
					if ipv6 {
						ip, delay = v6, tc.aaaa
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(delay):
						return []netip.Addr{ip}, nil
					}
				}, Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					ip := netip.MustParseAddrPort(addr).Addr()
					if tc.stallTCP && ip == v4 {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					if ip != tc.wantIP {
						t.Errorf("dialed %v, want %v", ip, tc.wantIP)
					}
					c, peer := net.Pipe()
					peer.Close()
					return c, nil
				}})
				start := time.Now()
				c, err := p.dial(context.Background(), "example.org", 443, "")
				if err != nil {
					t.Fatal(err)
				}
				c.Close()
				if elapsed := time.Since(start); elapsed != tc.wantTime {
					t.Fatalf("elapsed %v, want %v", elapsed, tc.wantTime)
				}
			})
		})
	}
}

func TestDialFiltersDestinationsAndLimitsRetries(t *testing.T) {
	self := netip.MustParseAddr("1.1.1.1")
	var calls atomic.Int32
	p := New(Options{SelfIPs: []netip.Addr{self}, LookupFamily: func(_ context.Context, _ string, ipv6 bool) ([]netip.Addr, error) {
		if ipv6 {
			t.Error("IPv6 disabled")
		}
		var out []netip.Addr
		for _, s := range []string{"127.0.0.1", "1.1.1.1", "::ffff:10.0.0.1", "169.254.169.254", "::1", "2606:4700:4700::1111", "8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.4", "8.8.8.5"} {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		calls.Add(1)
		if !netip.MustParsePrefix("8.8.8.0/24").Contains(netip.MustParseAddrPort(addr).Addr()) {
			t.Errorf("unexpected dial: %s", addr)
		}
		return nil, errors.New("refused")
	}})
	if _, err := p.dial(context.Background(), "example.org", 443, ""); err == nil || calls.Load() != maxAttempts {
		t.Fatalf("calls=%d, err=%v", calls.Load(), err)
	}
}

func TestCancelStalledLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		p := New(Options{LookupFamily: func(_ context.Context, _ string, _ bool) ([]netip.Addr, error) {
			<-release
			return nil, errors.New("late")
		}})
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := p.dial(ctx, "example.org", 443, ""); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Millisecond {
			t.Fatalf("returned %v after %v", err, time.Since(start))
		}
	})
}

func TestPreconnectSingleUse(t *testing.T) {
	if !canPreconnect {
		t.Skip("no socket check")
	}
	sock, peer := connPair(t)
	host := "chatgpt.com"
	addr := netip.MustParseAddrPort("1.1.1.1:443")
	var calls atomic.Int32
	p := New(Options{Stats: stats.New(0), Preconnect: []string{host},
		LookupFamily: func(context.Context, string, bool) ([]netip.Addr, error) { return []netip.Addr{addr.Addr()}, nil },
		Dial: func(_ context.Context, _, target string) (net.Conn, error) {
			if calls.Add(1) != 1 || target != addr.String() {
				return nil, errors.New("extra dial")
			}
			return sock, nil
		}})
	defer p.Close()
	slot := p.warm[host]
	slot.prepare(p, addr)
	slot.mu.Lock()
	started := slot.cancel != nil || slot.conn != nil
	slot.mu.Unlock()
	if started {
		t.Fatal("preconnected after a single request")
	}
	for range 10 {
		slot.prepare(p, addr)
	}
	deadline := time.Now().Add(time.Second)
	for p.o.Stats.PreconnectReady.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if slot.take(netip.MustParseAddrPort("8.8.8.8:443")) != nil {
		t.Fatal("connection handed out after DNS change")
	}
	c, err := p.dial(context.Background(), host, 443, "")
	if err != nil || c != sock {
		t.Fatalf("expected prepared socket: %v", err)
	}
	if calls.Load() != 1 || p.o.Stats.PreconnectHits.Load() != 1 || slot.take(addr) != nil {
		t.Fatal("duplicate dial or socket reuse")
	}
	p.Close()
	if _, err := c.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); err != nil || b[0] != 'X' {
		t.Fatal("unexpected data before handoff")
	}
}

func TestPreconnectDiscardsUnusable(t *testing.T) {
	if !canPreconnect {
		t.Skip("no socket check")
	}
	for _, reason := range []string{"expired", "unexpected data", "closed", "shutdown"} {
		t.Run(reason, func(t *testing.T) {
			c, peer := connPair(t)
			addr := netip.MustParseAddrPort("1.1.1.1:443")
			s := warmSlot{conn: c, addr: addr, until: time.Now().Add(time.Minute), timer: time.AfterFunc(time.Minute, func() {})}
			switch reason {
			case "expired":
				s.until = time.Now().Add(-time.Second)
			case "unexpected data", "closed":
				if reason == "closed" {
					peer.Close()
				} else if _, err := peer.Write([]byte("X")); err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(time.Second)
				for preconnectHealthy(c) && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
			case "shutdown":
				s.close()
			}
			if s.take(addr) != nil {
				t.Fatal("unusable socket handed to client")
			}
		})
	}
}

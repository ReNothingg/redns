package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const warmLifetime = 4 * time.Second

// One spare, unused TCP socket per configured TLS hostname. No TLS data is
// sent until a new connection passes the regular access, policy and IP checks.
type warmSlot struct {
	mu     sync.Mutex
	last   time.Time
	cancel context.CancelFunc
	conn   net.Conn
	addr   netip.AddrPort
	until  time.Time
	timer  *time.Timer
}

// Only speculate during a burst. A single request (or an idle timer) cannot
// generate a stream of background connections.
func (s *warmSlot) prepare(p *Proxy, addr netip.AddrPort) {
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	if !canPreconnect || p.forbidden(addr.Addr()) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	recent := now.Sub(s.last) < warmLifetime
	s.last = now
	if !recent || p.closed.Load() || s.cancel != nil || s.conn != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(time.Second, p.o.DialTimeout))
	s.cancel = cancel
	go func() {
		defer cancel()
		c, err := p.dialAddr(ctx, addr.String())
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cancel = nil
		if err != nil {
			return
		}
		if ctx.Err() != nil || p.closed.Load() {
			c.Close()
			return
		}
		s.conn, s.addr = c, addr
		s.until = time.Now().Add(warmLifetime)
		p.o.Stats.PreconnectReady.Add(1)
		s.timer = time.AfterFunc(warmLifetime, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.conn == c {
				c.Close()
				s.conn = nil
			}
		})
	}()
}

func (s *warmSlot) take(addr netip.AddrPort) net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conn
	if c == nil || s.addr != addr {
		return nil
	}
	s.timer.Stop()
	s.conn = nil
	if time.Now().Before(s.until) && preconnectHealthy(c) {
		return c
	}
	c.Close()
	return nil
}

func (s *warmSlot) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	if s.conn != nil {
		s.timer.Stop()
		s.conn.Close()
		s.conn = nil
	}
}

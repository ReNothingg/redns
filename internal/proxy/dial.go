package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

const (
	resolutionDelay = 20 * time.Millisecond
	attemptDelay    = 80 * time.Millisecond
	maxAttempts     = 4
)

// Resolve A and AAAA concurrently. Prefer IPv4 when both are available, but
// never block a usable family on the other family's DNS or TCP timeout.
func (p *Proxy) dialDirect(ctx context.Context, host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type lookup struct {
		family int
		ips    []netip.Addr
		err    error
	}
	type result struct {
		conn net.Conn
		err  error
	}
	resolved := make(chan lookup, 2)
	dialed := make(chan result)
	lookups := 1
	if p.o.IPv6Egress {
		lookups++
	}
	for family := range lookups {
		go func() {
			ips, err := p.o.LookupFamily(ctx, host, family == 1)
			resolved <- lookup{family, ips, err}
		}()
	}

	var queue [2][]netip.AddrPort
	var errs []error
	var timer *time.Timer
	var wake <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var attempts, pending, preferred int
	var waitUntil time.Time
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := preferred
		if len(queue[f]) == 0 {
			f = 1 - f
		}
		wake = nil
		if len(queue[f]) > 0 && attempts < maxAttempts {
			if delay := time.Until(waitUntil); delay > 0 {
				if timer == nil {
					timer = time.NewTimer(delay)
				} else {
					timer.Reset(delay)
				}
				wake = timer.C
			} else {
				addr := queue[f][0]
				queue[f] = queue[f][1:]
				preferred = 1 - f
				attempts++
				pending++
				waitUntil = time.Now().Add(attemptDelay)
				go func() {
					c, err := p.dialAddr(ctx, addr.String())
					select {
					case dialed <- result{c, err}:
					case <-ctx.Done():
						if c != nil {
							c.Close()
						}
					}
				}()
				continue
			}
		} else if pending == 0 && (lookups == 0 || attempts == maxAttempts) {
			if len(errs) == 0 {
				return nil, errors.New("no usable addresses for " + host)
			}
			return nil, errors.Join(errs...)
		}

		select {
		case r := <-resolved:
			lookups--
			if attempts == 0 && r.family == 0 {
				waitUntil = time.Time{}
			}
			if r.err != nil {
				errs = append(errs, r.err)
				continue
			}
			for _, ip := range r.ips {
				ip = ip.Unmap()
				if !ip.IsValid() || ip.Is6() != (r.family == 1) || p.forbidden(ip) {
					continue
				}
				addr := netip.AddrPortFrom(ip, uint16(port))
				if slot := p.warm[host]; slot != nil && port == p.o.TLSPort {
					if c := slot.take(addr); c != nil {
						p.o.Stats.PreconnectHits.Add(1)
						return c, nil
					}
				}
				if len(queue[r.family]) < maxAttempts {
					queue[r.family] = append(queue[r.family], addr)
				}
			}
			if attempts == 0 && r.family == 1 && lookups > 0 {
				waitUntil = time.Now().Add(resolutionDelay)
			}
		case r := <-dialed:
			pending--
			if r.err == nil {
				return r.conn, nil
			}
			errs = append(errs, r.err)
			waitUntil = time.Time{}
		case <-wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

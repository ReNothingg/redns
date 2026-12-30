package dnsx

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

type heldUpstream struct{ gate chan struct{} }

func (s *heldUpstream) String() string { return "old" }
func (s *heldUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	select {
	case <-s.gate:
		return (&stubExchanger{name: "old"}).Exchange(ctx, q)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestUncachedQueryAfterSwap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := testResolver(&fakeUpstream{}, 0)
		old := &heldUpstream{gate: make(chan struct{})}
		r.SetUpstream(&Upstream{primary: []exchanger{old}, timeout: time.Second})
		lookup := func(ch chan string) {
			q := query("same.example.")
			_, _, source := r.forward(context.Background(), q, q.Question[0], "same.example", Client{})
			ch <- source
		}
		first, second := make(chan string, 1), make(chan string, 1)
		go lookup(first)
		synctest.Wait()
		r.SetUpstream(&Upstream{primary: []exchanger{&stubExchanger{name: "new"}}, timeout: time.Second})
		go lookup(second)
		synctest.Wait()
		close(old.gate)
		if got := <-first; got != "old" {
			t.Fatal(got)
		}
		if got := <-second; got != "new" {
			t.Fatalf("request started after swap with empty cache returned source %q", got)
		}
		if e, fresh := r.cache.Get(cacheKey{name: "same.example", qtype: dns.TypeA}); !fresh || e.source != "new" {
			t.Fatal("late old answer replaced the new cache entry")
		}
	})
}

func TestProbeMatchesRealResolver(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Question = []dns.Question{{Name: "other.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	addr := pc.LocalAddr().String()
	up, err := NewUpstream([]string{addr}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := up.Exchange(context.Background(), query("example.com.")); err == nil {
		t.Fatal("expected resolver to reject mismatched question")
	}
	if result, err := ProbeUpstream(context.Background(), addr, time.Second); err == nil && result.Rcode == "NOERROR" {
		t.Error("probe reports NOERROR for response rejected by resolver")
	}
}

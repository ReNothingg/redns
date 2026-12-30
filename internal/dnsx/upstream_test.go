package dnsx

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type stubExchanger struct {
	name  string
	delay time.Duration
	rcode int
}

func (s *stubExchanger) String() string { return s.name }

func (s *stubExchanger) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m := new(dns.Msg)
	m.SetReply(q)
	m.Rcode = s.rcode
	if s.rcode == 0 {
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1"),
		}}
	}
	return m, nil
}

func TestUpstreamExchangeReturnsWinnerSource(t *testing.T) {
	slow := &stubExchanger{name: "slow", delay: 100 * time.Millisecond}
	fast := &stubExchanger{name: "fast"}
	up := &Upstream{primary: []exchanger{slow, fast}, timeout: time.Second}
	m, src, err := up.Exchange(context.Background(), query("example.com."))
	if err != nil || m == nil {
		t.Fatalf("exchange: m=%v err=%v", m, err)
	}
	if src != "fast" {
		t.Fatalf("source = %q, want fast", src)
	}
}

func TestUpstreamFallbackSource(t *testing.T) {
	bad := &stubExchanger{name: "bad", rcode: dns.RcodeServerFailure}
	reserve := &stubExchanger{name: "reserve"}
	up := &Upstream{primary: []exchanger{bad}, fallback: []exchanger{reserve}, timeout: time.Second}
	_, src, err := up.Exchange(context.Background(), query("example.com."))
	if err != nil {
		t.Fatal(err)
	}
	if src != "reserve" {
		t.Fatalf("source = %q, want reserve", src)
	}
}

func TestSourceName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"8.8.8.8", "8.8.8.8"},
		{"udp://8.8.8.8:5353", "8.8.8.8:5353"},
		{"tcp://9.9.9.9:53", "9.9.9.9"},
		{"tls://dns.google", "tls://dns.google"},
		{"tls://dns.google:8853", "tls://dns.google:8853"},
		{"https://dns.example/dns-query", "https://dns.example/dns-query"},
		{"https://user:secret@dns.example/dns-query?token=abc#frag", "https://dns.example/dns-query"},
		{"https://dns.example/my-private-path?token=abc", "https://dns.example"},
	}
	for _, c := range cases {
		e, err := parseUpstream(c.in, time.Second)
		if err != nil {
			t.Fatalf("parse %q: %v", c.in, err)
		}
		if got := sourceName(e); got != c.want {
			t.Errorf("sourceName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestValidateUpstream(t *testing.T) {
	valid := []string{
		"8.8.8.8", "8.8.8.8:5353", "1.0.0.1:53",
		"2001:4860:4860::8888", "[2001:4860:4860::8888]:53",
		"dns.google", "dns.google:5353",
		"udp://8.8.8.8", "udp://dns.google:5353", "tcp://9.9.9.9",
		"tcp://2001:4860:4860::8888", "udp://[2606:4700:4700::1111]:53",
		"tls://dns.google", "tls://dns.google:8853",
		"tls://1.1.1.1#cloudflare-dns.com", "tls://dns.google#dns.google",
		"tls://[2606:4700:4700::1111]#cloudflare-dns.com",
		"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query",
		"https://1.1.1.1/dns-query", "https://dns.example:8443/dns-query",
		"https://[2606:4700:4700::1111]/dns-query",
	}
	invalid := []string{
		"", "8.8.8", "1.2.3.4.5", "999.1.1.1", "8.8.8.8:0", "8.8.8.8:70000",
		"8.8.8.8:abc", "8.8.8.8,8.8.4.4", "dns google", "dns.google/path",
		"udp://", "tcp://", "udp://8.8.8", "udp://8.8.8.8:99999",
		"ftp://8.8.8.8", "tls://", "tls://1.1.1.1", "tls://2001:4860:4860::8888",
		"tls://dns.google#", "tls://bad_host",
		"https://", "http://dns.google/dns-query", "https://dns.google:99999/q",
		"https://dns google/dns-query", "https://user:pass@dns.google/dns-query",
	}
	for _, s := range valid {
		if err := ValidateUpstream(s); err != nil {
			t.Errorf("valid %q: %v", s, err)
		}
	}
	for _, s := range invalid {
		if err := ValidateUpstream(s); err == nil {
			t.Errorf("invalid %q accepted", s)
		}
	}
}

func TestValidateUpstreams(t *testing.T) {
	if err := ValidateUpstreams(nil, []string{"9.9.9.9"}); err == nil {
		t.Fatal("empty primary accepted")
	}
	if err := ValidateUpstreams([]string{"8.8.8.8"}, nil); err != nil {
		t.Fatalf("empty fallback rejected: %v", err)
	}
	if err := ValidateUpstreams([]string{"8.8.8.8"}, []string{"9.9.9"}); err == nil {
		t.Fatal("bad fallback accepted")
	}
}

func startTestDNS(t *testing.T, rcode int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = rcode
		if rcode == dns.RcodeSuccess {
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			}}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestProbeUpstream(t *testing.T) {
	addr := startTestDNS(t, dns.RcodeSuccess)
	res, err := ProbeUpstream(context.Background(), addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != addr || res.Rcode != "NOERROR" || res.MS < 0 {
		t.Fatalf("result = %+v", res)
	}
	bad := startTestDNS(t, dns.RcodeServerFailure)
	res, err = ProbeUpstream(context.Background(), bad, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rcode != "SERVFAIL" {
		t.Fatalf("rcode = %q", res.Rcode)
	}
	if _, err := ProbeUpstream(context.Background(), "8.8.8", time.Second); err == nil {
		t.Fatal("bad format accepted")
	}
}

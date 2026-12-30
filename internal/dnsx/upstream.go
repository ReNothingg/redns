package dnsx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type exchanger interface {
	Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
	String() string
}

type Upstream struct {
	primary  []exchanger
	fallback []exchanger
	timeout  time.Duration
}

func NewUpstream(primary, fallback []string, timeout time.Duration) (*Upstream, error) {
	if err := ValidateUpstreams(primary, fallback); err != nil {
		return nil, err
	}
	u := &Upstream{timeout: timeout}
	for _, s := range primary {
		e, err := parseUpstream(s, timeout)
		if err != nil {
			return nil, err
		}
		u.primary = append(u.primary, e)
	}
	for _, s := range fallback {
		e, err := parseUpstream(s, timeout)
		if err != nil {
			return nil, err
		}
		u.fallback = append(u.fallback, e)
	}
	return u, nil
}

func parseUpstream(s string, timeout time.Duration) (exchanger, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		scheme, rest = "udp", s
	}
	switch scheme {
	case "udp", "tcp":
		addr := withPort(rest, "53")
		p := &plainUpstream{addr: addr, tcpOnly: scheme == "tcp"}
		p.udp = &dns.Client{Net: "udp", Timeout: timeout, UDPSize: 1232}
		p.tcp = &dns.Client{Net: "tcp", Timeout: timeout}
		return p, nil
	case "tls":
		host, sni, _ := strings.Cut(rest, "#")
		if sni == "" {
			sni = host
			if h, _, err := net.SplitHostPort(host); err == nil {
				sni = h
			}
		}
		return &tlsUpstream{addr: withPort(host, "853"), c: &dns.Client{
			Net: "tcp-tls", Timeout: timeout,
			TLSConfig: &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		}}, nil
	case "https":
		return &dohUpstream{url: s, client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: timeout,
			},
		}}, nil
	default:
		return nil, fmt.Errorf("unsupported upstream %q", s)
	}
}

func withPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

type plainUpstream struct {
	addr     string
	tcpOnly  bool
	udp, tcp *dns.Client
}

func (p *plainUpstream) String() string { return p.addr }

func (p *plainUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if !p.tcpOnly {
		r, _, err := p.udp.ExchangeContext(ctx, m, p.addr)
		if err != nil || !r.Truncated {
			return r, err
		}
	}
	r, _, err := p.tcp.ExchangeContext(ctx, m, p.addr)
	return r, err
}

type tlsUpstream struct {
	addr string
	c    *dns.Client
}

func (t *tlsUpstream) String() string { return "tls://" + t.addr }

func (t *tlsUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	r, _, err := t.c.ExchangeContext(ctx, m, t.addr)
	return r, err
}

type dohUpstream struct {
	url    string
	client *http.Client
}

func (d *dohUpstream) String() string {
	u, err := url.Parse(d.url)
	if err != nil || u.Host == "" {
		return "https://…"
	}
	// Provider-specific paths can themselves contain account identifiers.
	label := "https://" + u.Host
	if u.EscapedPath() == "/dns-query" {
		label += "/dns-query"
	}
	return label
}

func (d *dohUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	id := m.Id
	m.Id = 0
	buf, err := m.Pack()
	m.Id = id
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(buf))
	if err != nil {
		return nil, errors.New("некорректный адрес DoH")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// net/http errors can contain the entire request URL.
		return nil, errors.New("не удалось выполнить запрос DoH")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	r.Id = id
	return r, nil
}

type result struct {
	msg    *dns.Msg
	source string
	err    error
}

func usable(m *dns.Msg) bool {
	return m != nil && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
}

func sourceName(e exchanger) string {
	switch v := e.(type) {
	case *plainUpstream:
		if h, p, err := net.SplitHostPort(v.addr); err == nil && p == "53" {
			return h
		}
		return v.addr
	case *tlsUpstream:
		if h, p, err := net.SplitHostPort(v.addr); err == nil && p == "853" {
			return "tls://" + h
		}
	}
	return e.String()
}

func (u *Upstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	r, src, err := u.race(ctx, u.primary, m)
	if usable(r) || len(u.fallback) == 0 || ctx.Err() != nil {
		return r, src, err
	}
	r2, src2, err2 := u.race(ctx, u.fallback, m)
	if usable(r2) {
		return r2, src2, nil
	}
	if r != nil {
		return r, src, nil
	}
	if r2 != nil {
		return r2, src2, nil
	}
	return nil, "", errors.Join(err, err2)
}

func (u *Upstream) race(ctx context.Context, group []exchanger, m *dns.Msg) (*dns.Msg, string, error) {
	ctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()
	ch := make(chan result, len(group))
	for _, e := range group {
		q := m.Copy()
		q.Id = dns.Id()
		go func(e exchanger, q *dns.Msg) {
			r, err := e.Exchange(ctx, q)
			if err != nil {
				err = fmt.Errorf("%s: %w", e, err)
				r = nil
			} else if r == nil || !r.Response || r.Id != q.Id || !sameQuestion(q, r) {
				r, err = nil, fmt.Errorf("%s: response does not match the query", e)
			}
			ch <- result{msg: r, source: sourceName(e), err: err}
		}(e, q)
	}
	var last *dns.Msg
	var lastSource string
	var errs []error
	for range group {
		res := <-ch
		if usable(res.msg) {
			return res.msg, res.source, nil
		}
		if res.msg != nil {
			last, lastSource = res.msg, res.source
		}
		if res.err != nil {
			errs = append(errs, res.err)
		}
	}
	if last != nil {
		return last, lastSource, nil
	}
	return nil, "", errors.Join(errs...)
}

func sameQuestion(q, r *dns.Msg) bool {
	if len(q.Question) != 1 || len(r.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func ValidateUpstream(server string) error {
	if server == "" || strings.TrimSpace(server) != server {
		return errors.New("пустой адрес или пробелы")
	}
	scheme, rest := "udp", server
	if strings.Contains(server, "://") {
		scheme, rest, _ = strings.Cut(server, "://")
	}
	switch scheme {
	case "udp", "tcp":
		return validateHostPort(rest)
	case "tls":
		host, sni, hasSni := strings.Cut(rest, "#")
		if err := validateHostPort(host); err != nil {
			return err
		}
		if hasSni {
			if sni == "" {
				return errors.New("пустой SNI после #")
			}
			if err := validateHostname(sni); err != nil {
				return fmt.Errorf("некорректный SNI %q", sni)
			}
		} else if hostIsIP(host) {
			return errors.New("для IP-хоста нужен SNI после #")
		}
		return nil
	case "https":
		u, err := url.Parse(server)
		if err != nil || u.Scheme != "https" || u.Host == "" || strings.HasSuffix(u.Host, ":") {
			return errors.New("некорректный URL")
		}
		if u.User != nil {
			return errors.New("учётные данные в URL не допускаются")
		}
		if err := validateHost(u.Hostname()); err != nil {
			return err
		}
		if p := u.Port(); p != "" {
			return validatePort(p)
		}
		return nil
	default:
		return errors.New("неподдерживаемая схема DNS-сервера")
	}
}

func hostIsIP(s string) bool {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return net.ParseIP(s[1:len(s)-1]) != nil
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(h) != nil
	}
	return false
}

func validateHostPort(s string) error {
	if s == "" {
		return errors.New("не указан хост")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		ip := net.ParseIP(s[1 : len(s)-1])
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("некорректный адрес %q", s)
		}
		return nil
	}
	if net.ParseIP(s) != nil {
		return nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if err := validateHost(host); err != nil {
			return err
		}
		return validatePort(port)
	}
	if strings.Contains(s, ":") {
		return fmt.Errorf("некорректный адрес %q", s)
	}
	return validateHost(s)
}

func validateHost(h string) error {
	if h == "" {
		return errors.New("не указан хост")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	digits := true
	for i := 0; i < len(h); i++ {
		if (h[i] < '0' || h[i] > '9') && h[i] != '.' {
			digits = false
			break
		}
	}
	if digits {
		return fmt.Errorf("некорректный IP %q", h)
	}
	return validateHostname(h)
}

func validateHostname(h string) error {
	name := strings.TrimSuffix(h, ".")
	if name == "" || len(name) > 253 {
		return fmt.Errorf("некорректное имя хоста %q", h)
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("некорректное имя хоста %q", h)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("некорректное имя хоста %q", h)
			}
		}
	}
	return nil
}

func validatePort(p string) error {
	if p == "" {
		return errors.New("некорректный порт")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return fmt.Errorf("некорректный порт %q", p)
		}
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("некорректный порт %q", p)
	}
	return nil
}

func ValidateUpstreams(primary, fallback []string) error {
	if len(primary) == 0 {
		return errors.New("нужен хотя бы один основной сервер")
	}
	if len(primary) > 32 || len(fallback) > 32 {
		return errors.New("слишком много серверов: максимум 32 на группу")
	}
	for i, s := range primary {
		if err := ValidateUpstream(s); err != nil {
			return fmt.Errorf("основной сервер №%d: %w", i+1, err)
		}
	}
	for i, s := range fallback {
		if err := ValidateUpstream(s); err != nil {
			return fmt.Errorf("резервный сервер №%d: %w", i+1, err)
		}
	}
	return nil
}

type ProbeResult struct {
	Source string `json:"source"`
	Rcode  string `json:"rcode"`
	MS     int64  `json:"ms"`
}

func ProbeUpstream(ctx context.Context, server string, timeout time.Duration) (ProbeResult, error) {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	up, err := NewUpstream([]string{server}, nil, timeout)
	if err != nil {
		return ProbeResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.RecursionDesired = true
	start := time.Now()
	m, source, err := up.Exchange(ctx, q)
	if err != nil {
		return ProbeResult{}, err
	}
	return ProbeResult{Source: source, Rcode: dns.RcodeToString[m.Rcode], MS: time.Since(start).Milliseconds()}, nil
}

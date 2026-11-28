package check

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"
)

// Checker é a interface comum a todos os tipos de verificação.
// Qualquer tipo que tenha o método Check satisfaz a interface
// implicitamente (não existe "implements" em Go).
type Checker interface {
	Check(ctx context.Context, svc Service) Result
}

// HTTPChecker faz uma requisição GET e avalia código de status,
// conteúdo, tempo de cada fase e certificado TLS.
type HTTPChecker struct {
	Client  *http.Client
	MaxBody int64 // bytes lidos do corpo
}

// TCPChecker resolve o nome e abre uma conexão TCP com host:porta.
type TCPChecker struct {
	Dialer   net.Dialer
	Resolver *net.Resolver
}

// NewHTTPChecker cria um verificador HTTP com cliente próprio.
// DisableKeepAlives obriga cada verificação a abrir uma conexão nova,
// para que DNS e conexão sejam medidos sempre (como um visitante novo).
// O timeout é controlado pelo context de cada verificação.
func NewHTTPChecker() *HTTPChecker {
	return &HTTPChecker{
		Client: &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyFromEnvironment,
				DisableKeepAlives: true,
				ForceAttemptHTTP2: true,
			},
		},
		MaxBody: 4 << 20, // 4 MiB
	}
}

// Defaults devolve o conjunto padrão de verificadores, indexado por tipo.
func Defaults() map[Kind]Checker {
	return map[Kind]Checker{
		KindHTTP: NewHTTPChecker(),
		KindTCP:  &TCPChecker{},
	}
}

func newResult(svc Service, start, end time.Time) Result {
	lat := end.Sub(start)
	return Result{
		ServiceID: svc.ID,
		Latency:   lat,
		LatencyMS: ms(lat),
		CheckedAt: start,
	}
}

// classifyLatency decide entre online e lento.
func classifyLatency(svc Service, lat time.Duration) Status {
	if svc.SlowThreshold.Duration > 0 && lat > svc.SlowThreshold.Duration {
		return StatusDegraded
	}
	return StatusUp
}

// describeErr traduz erros comuns de rede para mensagens legíveis.
func describeErr(err error) string {
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "tempo limite excedido"
	case errors.As(err, &dnsErr):
		return "falha de DNS: " + dnsErr.Err
	case errors.Is(err, context.Canceled):
		return "verificação cancelada"
	default:
		return err.Error()
	}
}

// countRedirects percorre a cadeia de respostas anteriores.
func countRedirects(resp *http.Response) int {
	n := 0
	for r := resp.Request; r != nil && r.Response != nil; r = r.Response.Request {
		n++
	}
	return n
}

// Check implementa Checker para HTTP.
func (h *HTTPChecker) Check(ctx context.Context, svc Service) Result {
	ctx, cancel := context.WithTimeout(ctx, svc.Timeout.Duration)
	defer cancel()

	start := time.Now()
	timer := newPhaseTimer()
	ctx = httptrace.WithClientTrace(ctx, timer.trace())

	fail := func(msg string) Result {
		end := time.Now()
		r := newResult(svc, start, end)
		r.Timing, r.RemoteIP = timer.result()
		r.Status, r.Error = StatusDown, msg
		return r
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.Target, nil)
	if err != nil {
		return fail(err.Error())
	}
	req.Header.Set("User-Agent", "Sentinela/1.0 (+monitor de disponibilidade)")

	resp, err := h.Client.Do(req)
	if err != nil {
		return fail(describeErr(err))
	}
	defer resp.Body.Close()

	// Lê o corpo calculando o hash ao mesmo tempo (io.MultiWriter).
	hasher := sha256.New()
	var body bytes.Buffer
	var dst io.Writer = hasher
	if svc.Contains != "" {
		dst = io.MultiWriter(hasher, &body)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, h.MaxBody))
	end := time.Now() // latência inclui o download do corpo

	r := newResult(svc, start, end)
	r.Timing, r.RemoteIP = timer.result()
	r.StatusCode = resp.StatusCode
	r.TLS = tlsInfo(resp.TLS, end)
	r.HTTP = &HTTPInfo{
		Proto:       resp.Proto,
		Bytes:       n,
		ContentType: resp.Header.Get("Content-Type"),
		Server:      resp.Header.Get("Server"),
		Redirects:   countRedirects(resp),
		FinalURL:    resp.Request.URL.String(),
		ContentHash: hex.EncodeToString(hasher.Sum(nil))[:16],
		Compressed:  resp.Uncompressed,
	}

	switch {
	case err != nil:
		r.Status, r.Error = StatusDown, "erro ao ler resposta: "+describeErr(err)
	case svc.ExpectedStatus != 0 && resp.StatusCode != svc.ExpectedStatus:
		r.Status = StatusDown
		r.Error = fmt.Sprintf("status %d (esperado %d)", resp.StatusCode, svc.ExpectedStatus)
	case svc.ExpectedStatus == 0 && resp.StatusCode >= 400:
		r.Status = StatusDown
		r.Error = fmt.Sprintf("status %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	case svc.Contains != "" && !bytes.Contains(body.Bytes(), []byte(svc.Contains)):
		r.Status = StatusDown
		r.Error = fmt.Sprintf("conteúdo esperado %q não encontrado", svc.Contains)
	case r.TLS != nil && r.TLS.DaysLeft < 0:
		r.Status, r.Error = StatusDown, "certificado TLS vencido"
	default:
		r.Status = classifyLatency(svc, r.Latency)
	}
	return r
}

// Check implementa Checker para TCP. O DNS é resolvido separadamente
// para que o tempo de resolução e o de conexão apareçam em fases distintas.
func (t *TCPChecker) Check(ctx context.Context, svc Service) Result {
	ctx, cancel := context.WithTimeout(ctx, svc.Timeout.Duration)
	defer cancel()

	start := time.Now()
	timing := &Timing{}
	host, port, _ := net.SplitHostPort(svc.Target) // validado em Normalize

	fail := func(msg string) Result {
		r := newResult(svc, start, time.Now())
		r.Status, r.Error, r.Timing = StatusDown, msg, timing
		return r
	}

	ips := []string{host}
	if net.ParseIP(host) == nil {
		resolver := t.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err := resolver.LookupHost(ctx, host)
		timing.DNSMS = ms(time.Since(start))
		if err != nil {
			return fail(describeErr(err))
		}
		ips = addrs
	}

	var lastErr error
	for _, ip := range ips { // tenta cada endereço até um responder
		connStart := time.Now()
		conn, err := t.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		if err != nil {
			lastErr = err
			continue
		}
		timing.ConnectMS = ms(time.Since(connStart))
		conn.Close()
		r := newResult(svc, start, time.Now())
		r.Timing, r.RemoteIP = timing, ip
		r.Status = classifyLatency(svc, r.Latency)
		return r
	}
	return fail(describeErr(lastErr))
}

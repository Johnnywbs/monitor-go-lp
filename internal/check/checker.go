package check

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Checker é a interface comum a todos os tipos de verificação.
// Qualquer tipo que tenha o método Check satisfaz a interface
// implicitamente (não existe "implements" em Go).
type Checker interface {
	Check(ctx context.Context, svc Service) Result
}

// HTTPChecker faz uma requisição GET e avalia código de status,
// conteúdo e tempo de resposta.
type HTTPChecker struct {
	Client  *http.Client
	MaxBody int64 // bytes lidos do corpo quando Contains é usado
}

// TCPChecker apenas tenta abrir uma conexão TCP com host:porta.
type TCPChecker struct {
	Dialer net.Dialer
}

// NewHTTPChecker cria um verificador HTTP com cliente próprio.
// O timeout é controlado pelo context de cada verificação.
func NewHTTPChecker() *HTTPChecker {
	return &HTTPChecker{
		Client: &http.Client{
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		MaxBody: 1 << 20, // 1 MiB
	}
}

// Defaults devolve o conjunto padrão de verificadores, indexado por tipo.
func Defaults() map[Kind]Checker {
	return map[Kind]Checker{
		KindHTTP: NewHTTPChecker(),
		KindTCP:  &TCPChecker{},
	}
}

func newResult(svc Service, start time.Time) Result {
	lat := time.Since(start)
	return Result{
		ServiceID: svc.ID,
		Latency:   lat,
		LatencyMS: float64(lat.Microseconds()) / 1000,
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

// Check implementa Checker para HTTP.
func (h *HTTPChecker) Check(ctx context.Context, svc Service) Result {
	ctx, cancel := context.WithTimeout(ctx, svc.Timeout.Duration)
	defer cancel()

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.Target, nil)
	if err != nil {
		r := newResult(svc, start)
		r.Status, r.Error = StatusDown, err.Error()
		return r
	}
	req.Header.Set("User-Agent", "Sentinela/1.0 (+monitor de disponibilidade)")

	resp, err := h.Client.Do(req)
	if err != nil {
		r := newResult(svc, start)
		r.Status, r.Error = StatusDown, describeErr(err)
		return r
	}
	defer resp.Body.Close()

	var body []byte
	if svc.Contains != "" {
		body, err = io.ReadAll(io.LimitReader(resp.Body, h.MaxBody))
	} else {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, h.MaxBody))
	}
	r := newResult(svc, start) // latência inclui a leitura do corpo
	r.StatusCode = resp.StatusCode

	switch {
	case err != nil:
		r.Status, r.Error = StatusDown, "erro ao ler resposta: "+describeErr(err)
	case svc.ExpectedStatus != 0 && resp.StatusCode != svc.ExpectedStatus:
		r.Status = StatusDown
		r.Error = fmt.Sprintf("status %d (esperado %d)", resp.StatusCode, svc.ExpectedStatus)
	case svc.ExpectedStatus == 0 && resp.StatusCode >= 400:
		r.Status = StatusDown
		r.Error = fmt.Sprintf("status %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	case svc.Contains != "" && !bytes.Contains(body, []byte(svc.Contains)):
		r.Status = StatusDown
		r.Error = fmt.Sprintf("conteúdo esperado %q não encontrado", svc.Contains)
	default:
		r.Status = classifyLatency(svc, r.Latency)
	}
	return r
}

// Check implementa Checker para TCP.
func (t *TCPChecker) Check(ctx context.Context, svc Service) Result {
	ctx, cancel := context.WithTimeout(ctx, svc.Timeout.Duration)
	defer cancel()

	start := time.Now()
	conn, err := t.Dialer.DialContext(ctx, "tcp", svc.Target)
	r := newResult(svc, start)
	if err != nil {
		r.Status, r.Error = StatusDown, describeErr(err)
		return r
	}
	conn.Close()
	r.Status = classifyLatency(svc, r.Latency)
	return r
}

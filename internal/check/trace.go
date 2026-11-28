package check

import (
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"sync"
	"time"
)

// phaseTimer mede as fases de uma requisição HTTP usando os ganchos
// (callbacks) de net/http/httptrace. Os ganchos podem ser chamados por
// goroutines diferentes (o DNS e as tentativas de conexão IPv4/IPv6
// rodam em paralelo), então o acesso é protegido por mutex.
//
// Com redirecionamentos há várias conexões; as durações são somadas.
type phaseTimer struct {
	mu        sync.Mutex
	dnsStart  time.Time
	connStart map[string]time.Time // por endereço (happy eyeballs)
	tlsStart  time.Time
	wrote     time.Time

	dns, connect, server time.Duration // connect soma TCP e TLS
	remoteIP             string
}

func newPhaseTimer() *phaseTimer {
	return &phaseTimer{connStart: make(map[string]time.Time)}
}

// mark registra o instante atual em *t.
func (p *phaseTimer) mark(t *time.Time) {
	p.mu.Lock()
	*t = time.Now()
	p.mu.Unlock()
}

// add soma em *d o tempo decorrido desde since (se since foi marcado).
func (p *phaseTimer) add(d *time.Duration, since time.Time) {
	p.mu.Lock()
	if !since.IsZero() {
		*d += time.Since(since)
	}
	p.mu.Unlock()
}

// trace devolve um ClientTrace cujos campos são closures que capturam p.
func (p *phaseTimer) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { p.mark(&p.dnsStart) },
		DNSDone:  func(httptrace.DNSDoneInfo) { p.add(&p.dns, p.get(&p.dnsStart)) },
		ConnectStart: func(_, addr string) {
			p.mu.Lock()
			p.connStart[addr] = time.Now()
			p.mu.Unlock()
		},
		ConnectDone: func(_, addr string, err error) {
			p.mu.Lock()
			if s, ok := p.connStart[addr]; ok && err == nil {
				p.connect += time.Since(s)
			}
			p.mu.Unlock()
		},
		TLSHandshakeStart: func() { p.mark(&p.tlsStart) },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			p.add(&p.connect, p.get(&p.tlsStart)) // conexão = TCP + TLS
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if addr, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
				p.mu.Lock()
				p.remoteIP = addr.IP.String()
				p.mu.Unlock()
			}
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { p.mark(&p.wrote) },
		GotFirstResponseByte: func() { p.add(&p.server, p.get(&p.wrote)) },
	}
}

// get lê um instante sob mutex.
func (p *phaseTimer) get(t *time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return *t
}

// result monta o Timing final.
func (p *phaseTimer) result() (*Timing, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return &Timing{DNSMS: ms(p.dns), ConnectMS: ms(p.connect), ServerMS: ms(p.server)}, p.remoteIP
}

// tlsInfo extrai versão e certificado de uma conexão TLS.
func tlsInfo(cs *tls.ConnectionState, now time.Time) *TLSInfo {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	cert := cs.PeerCertificates[0] // o certificado do próprio servidor
	issuer := cert.Issuer.CommonName
	if len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0] + " (" + cert.Issuer.CommonName + ")"
	}
	return &TLSInfo{
		Version:  tls.VersionName(cs.Version),
		Issuer:   issuer,
		Subject:  cert.Subject.CommonName,
		NotAfter: cert.NotAfter,
		DaysLeft: int(cert.NotAfter.Sub(now).Hours() / 24),
	}
}

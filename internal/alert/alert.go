// Package alert detecta mudanças de estado (queda, recuperação,
// certificado vencendo, conteúdo alterado) e envia notificações por
// diferentes canais.
package alert

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/check"
)

// Kind é o tipo de alerta.
type Kind string

const (
	KindDown      Kind = "down"      // serviço caiu
	KindRecovered Kind = "recovered" // serviço voltou
	KindCert      Kind = "cert"      // certificado TLS perto de vencer
	KindChanged   Kind = "changed"   // conteúdo da página mudou
	KindSecurity  Kind = "security"  // log: ataque de senha, acessos negados
	KindErrors    Kind = "errors"    // log: taxa de erros do servidor alta
)

// Alert é uma notificação gerada pelo monitor.
type Alert struct {
	ServiceID   string    `json:"service_id"`
	ServiceName string    `json:"service_name"`
	Target      string    `json:"target"`
	Kind        Kind      `json:"kind"`
	Message     string    `json:"message"`
	At          time.Time `json:"at"`
	Since       time.Time `json:"since,omitempty"`  // queda: quando começou a primeira falha
	Detail      string    `json:"detail,omitempty"` // queda: motivo (erro da verificação)
}

// Title gera um título curto para e-mail ou chat.
func (a Alert) Title() string {
	switch a.Kind {
	case KindDown:
		return "🔴 " + a.ServiceName + " está fora do ar"
	case KindRecovered:
		return "🟢 " + a.ServiceName + " voltou ao normal"
	case KindCert:
		return "🟠 Certificado de " + a.ServiceName + " vence em breve"
	case KindSecurity:
		return "🛡️ Segurança em " + a.ServiceName
	case KindErrors:
		return "🔴 Erros do servidor em " + a.ServiceName
	default:
		return "🔵 Conteúdo de " + a.ServiceName + " mudou"
	}
}

// Notifier é qualquer canal capaz de entregar um alerta.
type Notifier interface {
	Notify(ctx context.Context, a Alert) error
}

// Multi envia o alerta para vários canais e junta os erros.
type Multi []Notifier

func (m Multi) Notify(ctx context.Context, a Alert) error {
	var errs []error
	for _, n := range m {
		if err := n.Notify(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NotifierFunc permite usar uma função comum como Notifier.
type NotifierFunc func(ctx context.Context, a Alert) error

func (f NotifierFunc) Notify(ctx context.Context, a Alert) error { return f(ctx, a) }

// Detector transforma a sequência de resultados de cada serviço em
// alertas. Só alerta queda após Threshold falhas consecutivas, para
// evitar alarmes falsos por uma falha isolada.
//
// Detector não é seguro para uso concorrente: no monitor ele é usado
// por uma única goroutine (o agregador de resultados).
type Detector struct {
	Threshold int
	state     map[string]*svcState
}

type svcState struct {
	consecutive int  // falhas seguidas
	alerted     bool // já foi emitido alerta de queda
	since       time.Time
	certWarned  bool   // já avisou do certificado
	lastHash    string // hash do último conteúdo visto
}

// NewDetector cria um detector com o limite informado (mínimo 1).
func NewDetector(threshold int) *Detector {
	return &Detector{Threshold: max(threshold, 1), state: make(map[string]*svcState)}
}

// Forget descarta o estado de um serviço removido.
func (d *Detector) Forget(id string) { delete(d.state, id) }

// Observe registra um resultado e devolve os alertas gerados (zero ou mais).
func (d *Detector) Observe(svc check.Service, r check.Result) []Alert {
	st, ok := d.state[svc.ID]
	if !ok {
		st = &svcState{}
		d.state[svc.ID] = st
	}
	base := Alert{ServiceID: svc.ID, ServiceName: svc.Name, Target: svc.Target, At: r.CheckedAt}
	var out []Alert
	emit := func(k Kind, format string, args ...any) { // closure que acumula em out
		a := base
		a.Kind, a.Message = k, fmt.Sprintf(format, args...)
		out = append(out, a)
	}

	// 1) Disponibilidade
	if !r.Status.OK() {
		st.consecutive++
		if st.consecutive == 1 {
			st.since = r.CheckedAt
		}
		if !st.alerted && st.consecutive >= d.Threshold {
			st.alerted = true
			emit(KindDown, "%s falhou %d vez(es) seguida(s): %s", svc.Name, st.consecutive, r.Error)
			out[len(out)-1].Since, out[len(out)-1].Detail = st.since, r.Error
		}
	} else {
		if st.alerted {
			base.Since = st.since
			emit(KindRecovered, "%s voltou a responder após %s fora do ar (%.0f ms)",
				svc.Name, r.CheckedAt.Sub(st.since).Round(time.Second), r.LatencyMS)
		}
		st.consecutive, st.alerted = 0, false
	}

	// 2) Certificado TLS: avisa uma vez ao entrar na janela de aviso
	if r.TLS != nil {
		warn := r.TLS.DaysLeft <= svc.CertWarnDays
		if warn && !st.certWarned {
			emit(KindCert, "certificado de %s vence em %d dia(s) (%s), emitido por %s",
				svc.Name, r.TLS.DaysLeft, r.TLS.NotAfter.Format("02/01/2006"), r.TLS.Issuer)
		}
		st.certWarned = warn
	}

	// 3) Conteúdo: compara o hash com a última resposta válida
	if svc.WatchContent && r.Status.OK() && r.HTTP != nil && r.HTTP.ContentHash != "" {
		if st.lastHash != "" && st.lastHash != r.HTTP.ContentHash {
			emit(KindChanged, "conteúdo de %s mudou (%s → %s, %d bytes)",
				svc.Name, st.lastHash[:8], r.HTTP.ContentHash[:8], r.HTTP.Bytes)
		}
		st.lastHash = r.HTTP.ContentHash
	}
	return out
}

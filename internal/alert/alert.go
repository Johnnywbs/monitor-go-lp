// Package alert detecta mudanças de estado (queda e recuperação) e
// envia notificações por diferentes canais.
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
	KindDown      Kind = "down"
	KindRecovered Kind = "recovered"
)

// Alert é uma notificação gerada pelo monitor.
type Alert struct {
	ServiceID   string    `json:"service_id"`
	ServiceName string    `json:"service_name"`
	Target      string    `json:"target"`
	Kind        Kind      `json:"kind"`
	Message     string    `json:"message"`
	At          time.Time `json:"at"`
}

// Title gera um título curto para e-mail ou chat.
func (a Alert) Title() string {
	if a.Kind == KindDown {
		return "🔴 " + a.ServiceName + " está fora do ar"
	}
	return "🟢 " + a.ServiceName + " voltou ao normal"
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
}

// NewDetector cria um detector com o limite informado (mínimo 1).
func NewDetector(threshold int) *Detector {
	return &Detector{Threshold: max(threshold, 1), state: make(map[string]*svcState)}
}

// Forget descarta o estado de um serviço removido.
func (d *Detector) Forget(id string) { delete(d.state, id) }

// Observe registra um resultado e devolve um alerta, se houver.
func (d *Detector) Observe(svc check.Service, r check.Result) (Alert, bool) {
	st, ok := d.state[svc.ID]
	if !ok {
		st = &svcState{}
		d.state[svc.ID] = st
	}

	base := Alert{ServiceID: svc.ID, ServiceName: svc.Name, Target: svc.Target, At: r.CheckedAt}

	if !r.Status.OK() {
		st.consecutive++
		if st.consecutive == 1 {
			st.since = r.CheckedAt
		}
		if !st.alerted && st.consecutive >= d.Threshold {
			st.alerted = true
			base.Kind = KindDown
			base.Message = fmt.Sprintf("%s falhou %d vez(es) seguida(s): %s", svc.Name, st.consecutive, r.Error)
			return base, true
		}
		return Alert{}, false
	}

	wasAlerted, since := st.alerted, st.since
	st.consecutive, st.alerted = 0, false
	if wasAlerted {
		base.Kind = KindRecovered
		base.Message = fmt.Sprintf("%s voltou a responder após %s fora do ar (%.0f ms)",
			svc.Name, r.CheckedAt.Sub(since).Round(time.Second), r.LatencyMS)
		return base, true
	}
	return Alert{}, false
}

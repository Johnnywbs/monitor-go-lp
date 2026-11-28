package store

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/analytics"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/logwatch"
)

// ErrNotFound indica serviço inexistente.
var ErrNotFound = errors.New("serviço não encontrado")

// ErrExists indica id repetido.
var ErrExists = errors.New("já existe um serviço com esse id")

// Event é enviado aos assinantes (painel via SSE).
type Event struct {
	Type string `json:"type"` // "result", "alert", "services"
	Data any    `json:"data"`
}

// Summary é a visão de um serviço exibida no painel.
type Summary struct {
	Service      check.Service  `json:"service"`
	Status       check.Status   `json:"status"`
	StateSince   *time.Time     `json:"state_since,omitempty"` // desde quando está no ar (ou fora)
	Last         *check.Result  `json:"last,omitempty"`
	Checks       int            `json:"checks"`
	Failures     int            `json:"failures"`
	UptimePct    float64        `json:"uptime_pct"`     // % de verificações OK no histórico
	AvgLatencyMS float64        `json:"avg_latency_ms"` // média das verificações OK
	AvgTiming    *check.Timing  `json:"avg_timing,omitempty"`
	Outages24h   int            `json:"outages_24h"`       // quedas nas últimas 24h
	Downtime24hS float64        `json:"downtime_24h_s"`    // segundos fora do ar nas últimas 24h
	Outages      []Outage       `json:"outages,omitempty"` // mais recentes primeiro
	History      []check.Result `json:"history,omitempty"`
}

// Outage é uma queda: começa na primeira falha da sequência que gerou o
// alerta e termina na primeira verificação bem-sucedida depois dela.
type Outage struct {
	Start     time.Time  `json:"start"`
	End       *time.Time `json:"end,omitempty"` // nil = ainda fora do ar
	Cause     string     `json:"cause"`
	DurationS float64    `json:"duration_s"`
}

type entry struct {
	svc        check.Service
	history    *Ring[check.Result]
	outages    *Ring[Outage]
	last       *check.Result
	checks     int
	failures   int
	stateOK    bool
	stateSince time.Time
}

// Store é seguro para uso concorrente: leituras (painel) usam RLock e
// escritas (agregador) usam Lock.
type Store struct {
	mu       sync.RWMutex
	entries  map[string]*entry
	alerts   *Ring[alert.Alert]
	histSize int
	log      *json.Encoder // opcional: grava cada resultado em JSON Lines
	visits   analytics.Snapshot
	logs     map[string]logwatch.Stats // por nome da fonte

	subMu sync.Mutex
	subs  map[chan Event]struct{}
}

// New cria um Store que mantém histSize resultados por serviço.
func New(histSize int) *Store {
	return &Store{
		entries:  make(map[string]*entry),
		alerts:   NewRing[alert.Alert](200),
		logs:     make(map[string]logwatch.Stats),
		histSize: max(histSize, 1),
		subs:     make(map[chan Event]struct{}),
	}
}

// SetResultLog faz o Store gravar cada resultado em w (um JSON por linha).
func (s *Store) SetResultLog(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = json.NewEncoder(w)
}

// Add registra um serviço.
func (s *Store) Add(svc check.Service) error {
	s.mu.Lock()
	if _, ok := s.entries[svc.ID]; ok {
		s.mu.Unlock()
		return ErrExists
	}
	s.entries[svc.ID] = &entry{svc: svc, history: NewRing[check.Result](s.histSize), outages: NewRing[Outage](50)}
	s.mu.Unlock()
	s.publish(Event{Type: "services"})
	return nil
}

// Remove apaga um serviço.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	if _, ok := s.entries[id]; !ok {
		s.mu.Unlock()
		return ErrNotFound
	}
	delete(s.entries, id)
	s.mu.Unlock()
	s.publish(Event{Type: "services"})
	return nil
}

// Service devolve a configuração de um serviço.
func (s *Store) Service(id string) (check.Service, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[id]
	if !ok {
		return check.Service{}, false
	}
	return e.svc, true
}

// Record guarda um resultado. Devolve o serviço correspondente e false
// se ele tiver sido removido enquanto a verificação estava em andamento.
func (s *Store) Record(r check.Result) (check.Service, bool) {
	s.mu.Lock()
	e, ok := s.entries[r.ServiceID]
	if !ok {
		s.mu.Unlock()
		return check.Service{}, false
	}
	e.history.Push(r)
	if ok := r.Status.OK(); e.last == nil || ok != e.stateOK { // mudou de estado
		e.stateOK, e.stateSince = ok, r.CheckedAt
	}
	e.last = &r
	e.checks++
	if !r.Status.OK() {
		e.failures++
	}
	if s.log != nil {
		_ = s.log.Encode(r)
	}
	sum := summarize(e, false)
	svc := e.svc
	s.mu.Unlock()

	s.publish(Event{Type: "result", Data: sum})
	return svc, true
}

// AddAlert guarda um alerta e o envia aos assinantes. Alertas de queda
// abrem um registro de queda; os de recuperação o fecham.
func (s *Store) AddAlert(a alert.Alert) {
	s.mu.Lock()
	s.alerts.Push(a)
	if e, ok := s.entries[a.ServiceID]; ok {
		switch a.Kind {
		case alert.KindDown:
			start := a.Since
			if start.IsZero() {
				start = a.At
			}
			e.outages.Push(Outage{Start: start, Cause: a.Detail})
		case alert.KindRecovered:
			if o, ok := e.outages.Newest(); ok && o.End == nil {
				end := a.At
				o.End = &end
			}
		}
	}
	var sum *Summary
	if e, ok := s.entries[a.ServiceID]; ok {
		x := summarize(e, false)
		sum = &x
	}
	s.mu.Unlock()
	s.publish(Event{Type: "alert", Data: a})
	if sum != nil { // contagem de quedas já atualizada
		s.publish(Event{Type: "result", Data: *sum})
	}
}

// SetLogStats guarda as estatísticas de uma fonte de log e as envia ao painel.
func (s *Store) SetLogStats(st logwatch.Stats) {
	s.mu.Lock()
	s.logs[st.Source] = st
	s.mu.Unlock()
	s.publish(Event{Type: "logs", Data: st})
}

// LogStats devolve as estatísticas de todas as fontes de log.
func (s *Store) LogStats() []logwatch.Stats {
	s.mu.RLock()
	out := make([]logwatch.Stats, 0, len(s.logs))
	for _, st := range s.logs {
		out = append(out, st)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// SetAnalytics guarda o resumo de acessos e o envia ao painel.
func (s *Store) SetAnalytics(snap analytics.Snapshot) {
	s.mu.Lock()
	s.visits = snap
	s.mu.Unlock()
	s.publish(Event{Type: "analytics", Data: snap})
}

// Analytics devolve o último resumo de acessos (Enabled=false se não configurado).
func (s *Store) Analytics() analytics.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.visits
}

// Alerts devolve os alertas do mais recente para o mais antigo.
func (s *Store) Alerts() []alert.Alert {
	s.mu.RLock()
	items := s.alerts.Items()
	s.mu.RUnlock()
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	return items
}

// Summaries devolve todos os serviços ordenados por nome.
func (s *Store) Summaries(withHistory bool) []Summary {
	s.mu.RLock()
	out := make([]Summary, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, summarize(e, withHistory))
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Service.Name < out[j].Service.Name })
	return out
}

// Get devolve o resumo de um serviço com histórico.
func (s *Store) Get(id string) (Summary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[id]
	if !ok {
		return Summary{}, ErrNotFound
	}
	return summarize(e, true), nil
}

// summarize deve ser chamada com s.mu travado.
func summarize(e *entry, withHistory bool) Summary {
	hist := e.history.Items()
	sum := Summary{Service: e.svc, Checks: e.checks, Failures: e.failures, Status: check.StatusUnknown}
	if e.last != nil {
		last := *e.last
		since := e.stateSince
		sum.Last, sum.Status, sum.StateSince = &last, last.Status, &since
	}

	var okCount int
	var latSum float64
	var tsum check.Timing
	var timed int
	for _, r := range hist {
		if !r.Status.OK() {
			continue
		}
		okCount++
		latSum += r.LatencyMS
		if t := r.Timing; t != nil {
			timed++
			tsum.DNSMS += t.DNSMS
			tsum.ConnectMS += t.ConnectMS
			tsum.ServerMS += t.ServerMS
		}
	}
	if len(hist) > 0 {
		sum.UptimePct = 100 * float64(okCount) / float64(len(hist))
	}
	if okCount > 0 {
		sum.AvgLatencyMS = latSum / float64(okCount)
	}
	if timed > 0 {
		n := float64(timed)
		sum.AvgTiming = &check.Timing{DNSMS: tsum.DNSMS / n, ConnectMS: tsum.ConnectMS / n, ServerMS: tsum.ServerMS / n}
	}

	// Quedas: contagem e tempo fora nas últimas 24h (recortando no limite da janela).
	now := time.Now()
	windowStart := now.Add(-24 * time.Hour)
	outages := e.outages.Items()
	for i := len(outages) - 1; i >= 0; i-- { // mais recentes primeiro
		o := outages[i]
		end := now
		if o.End != nil {
			end = *o.End
		}
		o.DurationS = end.Sub(o.Start).Seconds()
		if end.After(windowStart) {
			sum.Outages24h++
			sum.Downtime24hS += end.Sub(maxTime(o.Start, windowStart)).Seconds()
		}
		if withHistory {
			sum.Outages = append(sum.Outages, o)
		}
	}
	if withHistory {
		sum.History = hist
	}
	return sum
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Subscribe devolve um canal de eventos e uma função para cancelar a
// assinatura.
func (s *Store) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.subMu.Lock()
			delete(s.subs, ch)
			s.subMu.Unlock()
			close(ch)
		})
	}
}

// publish nunca bloqueia: se um cliente estiver lento e o buffer
// dele estiver cheio, o evento é descartado só para ele.
func (s *Store) publish(ev Event) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

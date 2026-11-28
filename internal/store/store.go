package store

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"sync"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/analytics"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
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
	Last         *check.Result  `json:"last,omitempty"`
	Checks       int            `json:"checks"`
	Failures     int            `json:"failures"`
	UptimePct    float64        `json:"uptime_pct"`     // sobre o histórico em memória
	AvgLatencyMS float64        `json:"avg_latency_ms"` // média das verificações OK
	P50MS        float64        `json:"p50_ms"`         // mediana
	P95MS        float64        `json:"p95_ms"`         // 95% das verificações abaixo disso
	P99MS        float64        `json:"p99_ms"`
	AvgTiming    *check.Timing  `json:"avg_timing,omitempty"` // média de cada fase
	History      []check.Result `json:"history,omitempty"`
}

type entry struct {
	svc      check.Service
	history  *Ring[check.Result]
	last     *check.Result
	checks   int
	failures int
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

	subMu sync.Mutex
	subs  map[chan Event]struct{}
}

// New cria um Store que mantém histSize resultados por serviço.
func New(histSize int) *Store {
	return &Store{
		entries:  make(map[string]*entry),
		alerts:   NewRing[alert.Alert](200),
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
	s.entries[svc.ID] = &entry{svc: svc, history: NewRing[check.Result](s.histSize)}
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

// AddAlert guarda um alerta e o envia aos assinantes.
func (s *Store) AddAlert(a alert.Alert) {
	s.mu.Lock()
	s.alerts.Push(a)
	s.mu.Unlock()
	s.publish(Event{Type: "alert", Data: a})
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
		sum.Last, sum.Status = &last, last.Status
	}
	var lats []float64
	var tsum check.Timing
	var timed int
	for _, r := range hist {
		if !r.Status.OK() {
			continue
		}
		lats = append(lats, r.LatencyMS)
		if t := r.Timing; t != nil {
			timed++
			tsum.DNSMS += t.DNSMS
			tsum.ConnectMS += t.ConnectMS
			tsum.ServerMS += t.ServerMS
		}
	}
	if len(hist) > 0 {
		sum.UptimePct = 100 * float64(len(lats)) / float64(len(hist))
	}
	if len(lats) > 0 {
		var total float64
		for _, v := range lats {
			total += v
		}
		sum.AvgLatencyMS = total / float64(len(lats))
		sort.Float64s(lats)
		sum.P50MS = Percentile(lats, 50)
		sum.P95MS = Percentile(lats, 95)
		sum.P99MS = Percentile(lats, 99)
	}
	if timed > 0 {
		n := float64(timed)
		sum.AvgTiming = &check.Timing{DNSMS: tsum.DNSMS / n, ConnectMS: tsum.ConnectMS / n, ServerMS: tsum.ServerMS / n}
	}
	if withHistory {
		sum.History = hist
	}
	return sum
}

// Percentile calcula o percentil p (0-100) de valores já ordenados,
// pelo método do "rank mais próximo".
func Percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[min(max(rank, 1), len(sorted))-1]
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

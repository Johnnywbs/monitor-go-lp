package store

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"sync"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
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
	var ok int
	var lat float64
	for _, r := range hist {
		if r.Status.OK() {
			ok++
			lat += r.LatencyMS
		}
	}
	if len(hist) > 0 {
		sum.UptimePct = 100 * float64(ok) / float64(len(hist))
	}
	if ok > 0 {
		sum.AvgLatencyMS = lat / float64(ok)
	}
	if withHistory {
		sum.History = hist
	}
	return sum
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

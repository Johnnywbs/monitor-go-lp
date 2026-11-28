// Package monitor coordena as verificações concorrentes.
//
// Modelo de concorrência:
//
//	goroutine por serviço ──┐
//	goroutine por serviço ──┼──> chan results ──> agregador ──> Store (painel)
//	goroutine por serviço ──┘                        │
//	                                                 └──> chan alerts ──> notificador
//
// Cada serviço tem sua própria goroutine com um time.Ticker, então um
// serviço lento nunca atrasa os outros. Um semáforo (canal com buffer)
// limita quantas verificações ficam em andamento ao mesmo tempo.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/store"
)

// Options configura o Monitor.
type Options struct {
	Checkers       map[check.Kind]check.Checker
	Store          *store.Store
	Notifier       alert.Notifier
	Threshold      int // falhas seguidas antes de alertar
	MaxConcurrency int // verificações simultâneas
	Logger         *slog.Logger
}

// Monitor agenda e executa as verificações.
type Monitor struct {
	opt      Options
	detector *alert.Detector
	results  chan check.Result
	alerts   chan alert.Alert
	sem      chan struct{}

	mu      sync.Mutex
	ctx     context.Context // definido em Start
	workers map[string]*worker
	pending []check.Service // adicionados antes de Start
	wg      sync.WaitGroup
	removed chan string
	started bool
}

type worker struct {
	cancel  context.CancelFunc
	trigger chan struct{}
}

// New cria um monitor. Ainda não inicia goroutines.
func New(opt Options) *Monitor {
	if opt.Checkers == nil {
		opt.Checkers = check.Defaults()
	}
	if opt.Store == nil {
		opt.Store = store.New(100)
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Notifier == nil {
		opt.Notifier = alert.LogNotifier{Logger: opt.Logger}
	}
	if opt.MaxConcurrency <= 0 {
		opt.MaxConcurrency = 32
	}
	return &Monitor{
		opt:      opt,
		detector: alert.NewDetector(opt.Threshold),
		results:  make(chan check.Result, 64),
		alerts:   make(chan alert.Alert, 32),
		sem:      make(chan struct{}, opt.MaxConcurrency),
		workers:  make(map[string]*worker),
		removed:  make(chan string, 16),
	}
}

// Store devolve o armazenamento usado pelo monitor.
func (m *Monitor) Store() *store.Store { return m.opt.Store }

// Add valida e cadastra um serviço; se o monitor já estiver rodando,
// a goroutine do serviço começa imediatamente.
func (m *Monitor) Add(svc check.Service) (check.Service, error) {
	if err := svc.Normalize(); err != nil {
		return svc, err
	}
	if _, ok := m.opt.Checkers[svc.Kind]; !ok {
		return svc, fmt.Errorf("sem verificador para o tipo %q", svc.Kind)
	}
	m.mu.Lock() // mantém Store e workers consistentes entre si
	defer m.mu.Unlock()
	if err := m.opt.Store.Add(svc); err != nil {
		return svc, err
	}
	if m.started {
		m.spawn(svc)
	} else {
		m.pending = append(m.pending, svc)
	}
	return svc, nil
}

// Remove para a goroutine do serviço e apaga seus dados.
func (m *Monitor) Remove(id string) error {
	m.mu.Lock()
	if err := m.opt.Store.Remove(id); err != nil {
		m.mu.Unlock()
		return err
	}
	if w, ok := m.workers[id]; ok {
		w.cancel()
		delete(m.workers, id)
	}
	for i, s := range m.pending {
		if s.ID == id {
			m.pending = append(m.pending[:i], m.pending[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	select {
	case m.removed <- id: // o agregador limpa o estado do detector
	default:
	}
	return nil
}

// Trigger pede uma verificação imediata, fora do intervalo.
func (m *Monitor) Trigger(id string) error {
	m.mu.Lock()
	w, ok := m.workers[id]
	m.mu.Unlock()
	if !ok {
		return store.ErrNotFound
	}
	select {
	case w.trigger <- struct{}{}:
	default: // já existe um pedido pendente
	}
	return nil
}

// Raise registra um alerta vindo de fora das verificações (por exemplo,
// da leitura de logs) e o envia pelos mesmos canais de notificação.
func (m *Monitor) Raise(a alert.Alert) {
	m.opt.Store.AddAlert(a)
	select {
	case m.alerts <- a:
	default:
		m.opt.Logger.Error("fila de alertas cheia; alerta descartado", "origem", a.ServiceName)
	}
}

// Start inicia o agregador, o notificador e uma goroutine por serviço.
func (m *Monitor) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return errors.New("monitor já iniciado")
	}
	m.started, m.ctx = true, ctx

	m.wg.Add(2)
	go m.aggregate(ctx)
	go m.notify(ctx)

	for _, svc := range m.pending {
		m.spawn(svc)
	}
	m.pending = nil
	return nil
}

// Wait bloqueia até todas as goroutines terminarem (após cancelar ctx).
func (m *Monitor) Wait() { m.wg.Wait() }

// spawn deve ser chamada com m.mu travado.
func (m *Monitor) spawn(svc check.Service) {
	ctx, cancel := context.WithCancel(m.ctx)
	w := &worker{cancel: cancel, trigger: make(chan struct{}, 1)}
	m.workers[svc.ID] = w
	m.wg.Add(1)
	go m.watch(ctx, svc, w.trigger)
}

// watch é o laço de vida de um serviço.
func (m *Monitor) watch(ctx context.Context, svc check.Service, trigger <-chan struct{}) {
	defer m.wg.Done()
	ticker := time.NewTicker(svc.Interval.Duration)
	defer ticker.Stop()

	m.runCheck(ctx, svc) // primeira verificação imediata
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.runCheck(ctx, svc)
		case <-trigger:
			m.runCheck(ctx, svc)
		}
	}
}

func (m *Monitor) runCheck(ctx context.Context, svc check.Service) {
	select { // adquire uma vaga no semáforo
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return
	}
	r := m.opt.Checkers[svc.Kind].Check(ctx, svc)
	<-m.sem // libera a vaga

	if ctx.Err() != nil {
		return // serviço removido ou monitor encerrando
	}
	select {
	case m.results <- r:
	case <-ctx.Done():
	}
}

// aggregate é a única goroutine que escreve resultados e usa o
// Detector, por isso o Detector não precisa de mutex.
func (m *Monitor) aggregate(ctx context.Context) {
	defer m.wg.Done()
	last := make(map[string]check.Status) // último status registrado no log
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-m.removed:
			m.detector.Forget(id)
			delete(last, id)
		case r := <-m.results:
			svc, ok := m.opt.Store.Record(r)
			if !ok {
				continue
			}
			// Mudanças de estado (inclusive a primeira verificação) aparecem
			// no terminal; cada verificação individual só com -v.
			level := slog.LevelDebug
			if prev, seen := last[svc.ID]; !seen || prev != r.Status {
				level = slog.LevelInfo
				last[svc.ID] = r.Status
			}
			attrs := []any{"servico", svc.Name, "status", r.Status, "ms", int(r.LatencyMS + 0.5)}
			if r.Error != "" {
				attrs = append(attrs, "erro", r.Error)
			}
			m.opt.Logger.Log(ctx, level, "verificação", attrs...)
			for _, a := range m.detector.Observe(svc, r) {
				m.opt.Store.AddAlert(a)
				select {
				case m.alerts <- a:
				default:
					m.opt.Logger.Error("fila de alertas cheia; alerta descartado", "servico", svc.ID)
				}
			}
		}
	}
}

// notify envia alertas em uma goroutine separada para que um SMTP ou
// webhook lento não trave o processamento dos resultados.
func (m *Monitor) notify(ctx context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-m.alerts:
			nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			if err := m.opt.Notifier.Notify(nctx, a); err != nil {
				m.opt.Logger.Error("falha ao notificar", "servico", a.ServiceID, "erro", err)
			}
			cancel()
		}
	}
}

// CheckAll verifica todos os serviços uma única vez. Com concurrent=true
// usa uma goroutine por serviço e sync.WaitGroup; com false, executa em
// sequência. Serve para comparar os dois modelos (flag -once).
func CheckAll(ctx context.Context, checkers map[check.Kind]check.Checker, svcs []check.Service, concurrent bool) []check.Result {
	results := make([]check.Result, len(svcs))
	if !concurrent {
		for i, s := range svcs {
			results[i] = checkers[s.Kind].Check(ctx, s)
		}
		return results
	}
	var wg sync.WaitGroup
	for i, s := range svcs {
		wg.Add(1)
		go func() { // Go 1.22+: i e s são novas variáveis a cada iteração
			defer wg.Done()
			results[i] = checkers[s.Kind].Check(ctx, s) // cada goroutine escreve em um índice próprio
		}()
	}
	wg.Wait()
	return results
}

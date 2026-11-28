package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/store"
)

// fakeChecker devolve o status configurado e conta as chamadas.
type fakeChecker struct {
	status atomic.Int32
	delay  time.Duration
	calls  atomic.Int32
}

func (f *fakeChecker) Check(ctx context.Context, svc check.Service) check.Result {
	f.calls.Add(1)
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
	}
	return check.Result{ServiceID: svc.ID, Status: check.Status(f.status.Load()), CheckedAt: time.Now()}
}

func TestMonitorAlertsAndRecovery(t *testing.T) {
	fc := &fakeChecker{}
	fc.status.Store(int32(check.StatusDown))

	var mu sync.Mutex
	var got []alert.Kind
	notifier := alert.NotifierFunc(func(_ context.Context, a alert.Alert) error {
		mu.Lock()
		got = append(got, a.Kind)
		mu.Unlock()
		return nil
	})

	st := store.New(50)
	m := New(Options{Checkers: map[check.Kind]check.Checker{check.KindHTTP: fc}, Store: st, Notifier: notifier, Threshold: 2})
	if _, err := m.Add(check.Service{Name: "svc", Target: "http://exemplo", Interval: check.Duration{Duration: 2 * time.Second}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// Primeira verificação é imediata; a segunda vem pelo Trigger.
	waitFor(t, func() bool { return fc.calls.Load() >= 1 })
	m.Trigger("svc")
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 1 })

	fc.status.Store(int32(check.StatusUp))
	m.Trigger("svc")
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })

	mu.Lock()
	if got[0] != alert.KindDown || got[1] != alert.KindRecovered {
		t.Fatalf("alertas = %v", got)
	}
	mu.Unlock()
	if n := len(st.Alerts()); n != 2 {
		t.Fatalf("store tem %d alertas", n)
	}

	if err := m.Remove("svc"); err != nil {
		t.Fatal(err)
	}
	if err := m.Trigger("svc"); err == nil {
		t.Fatal("Trigger deveria falhar após Remove")
	}
	cancel()
	m.Wait() // não pode travar
}

func TestCheckAllConcurrentIsFaster(t *testing.T) {
	fc := &fakeChecker{delay: 100 * time.Millisecond}
	fc.status.Store(int32(check.StatusUp))
	checkers := map[check.Kind]check.Checker{check.KindHTTP: fc}
	svcs := make([]check.Service, 10)
	for i := range svcs {
		svcs[i] = check.Service{ID: string(rune('a' + i)), Kind: check.KindHTTP}
	}

	start := time.Now()
	res := CheckAll(context.Background(), checkers, svcs, true)
	conc := time.Since(start)

	start = time.Now()
	CheckAll(context.Background(), checkers, svcs, false)
	seq := time.Since(start)

	if len(res) != 10 || res[3].ServiceID != "d" {
		t.Fatalf("resultados fora de ordem: %+v", res)
	}
	if conc > 400*time.Millisecond || seq < time.Second {
		t.Fatalf("concorrente=%v sequencial=%v", conc, seq)
	}
	t.Logf("10 serviços de 100ms: concorrente=%v, sequencial=%v", conc.Round(time.Millisecond), seq.Round(time.Millisecond))
}

func TestSlowServiceDoesNotBlockOthers(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer fast.Close()

	st := store.New(10)
	m := New(Options{Store: st, Threshold: 1})
	m.Add(check.Service{Name: "lento", Target: slow.URL, Timeout: check.Duration{Duration: 5 * time.Second}})
	m.Add(check.Service{Name: "rapido", Target: fast.URL})
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)

	waitFor(t, func() bool { s, _ := st.Get("rapido"); return s.Checks > 0 })
	if s, _ := st.Get("lento"); s.Checks != 0 {
		t.Fatal("o serviço lento não deveria ter terminado ainda")
	}
	cancel()
	m.Wait()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condição não satisfeita a tempo")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

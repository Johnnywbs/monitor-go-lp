package analytics

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	RequestGap = 20 * time.Millisecond // testes rápidos
	m.Run()
}

// fakeGoatCounter imita a API e registra o horário de cada consulta.
type fakeGoatCounter struct {
	*httptest.Server
	mu    sync.Mutex
	times []time.Time
	paths []string
	fail  atomic.Int32 // quantas respostas 429 devolver antes de responder
}

func newFake(t *testing.T) *fakeGoatCounter {
	f := &fakeGoatCounter{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.times = append(f.times, time.Now())
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer segredo" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unknown token"}`))
			return
		}
		if f.fail.Load() > 0 {
			f.fail.Add(-1)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if _, err := time.Parse(time.RFC3339, r.URL.Query().Get("start")); err != nil {
			t.Errorf("start inválido: %s", r.URL.RawQuery)
		}
		var body any
		switch r.URL.Path {
		case "/api/v0/stats/total":
			body = map[string]any{"total": 9, "stats": []map[string]any{
				{"day": "2026-11-27", "daily": 4}, {"day": "2026-11-28", "daily": 5},
			}}
		case "/api/v0/stats/hits":
			body = map[string]any{"hits": []map[string]any{{"path": "/monitor-go-lp/", "title": "Sentinela", "count": 9}}}
		case "/api/v0/stats/systems":
			body = map[string]any{"stats": []map[string]any{
				{"name": "Android", "count": 5}, {"name": "", "count": 3}, {"name": "Linux", "count": 0},
			}}
		case "/api/v0/stats/browsers":
			body = map[string]any{"stats": []map[string]any{{"name": "Chrome", "count": 9}}}
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeGoatCounter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.times)
}

func client(f *fakeGoatCounter, token string) *Client {
	return &Client{BaseURL: f.URL, Token: token, HTTP: f.Client(), Now: time.Now}
}

func TestTodayIsOneRequest(t *testing.T) {
	f := newFake(t)
	n, err := client(f, "segredo").Today(context.Background())
	if err != nil || n != 9 || f.count() != 1 {
		t.Fatalf("Today = %d, %v; consultas = %d", n, err, f.count())
	}
}

func TestDetailsSpacedAndCached(t *testing.T) {
	f := newFake(t)
	c := client(f, "segredo")
	d, err := c.Details(context.Background(), "7d")
	if err != nil {
		t.Fatal(err)
	}
	if d.Total != 9 || len(d.Daily) != 2 || len(d.TopPages) != 1 {
		t.Fatalf("detalhes: %+v", d)
	}
	// Sem nome e com zero visitas são descartados.
	if len(d.Systems) != 1 || d.Systems[0].Name != "Android" || d.Browsers[0].Name != "Chrome" {
		t.Fatalf("sistemas %+v navegadores %+v", d.Systems, d.Browsers)
	}
	if f.count() != 4 {
		t.Fatalf("esperava 4 consultas, foram %d", f.count())
	}
	// O limitador espaça as consultas mesmo partindo de goroutines paralelas.
	f.mu.Lock()
	for i := 1; i < len(f.times); i++ {
		if gap := f.times[i].Sub(f.times[i-1]); gap < RequestGap*8/10 {
			t.Errorf("consultas %d e %d separadas por só %v", i-1, i, gap)
		}
	}
	f.mu.Unlock()

	// Segunda chamada no mesmo período vem do cache.
	if _, err := c.Details(context.Background(), "7d"); err != nil || f.count() != 4 {
		t.Fatalf("cache não usado: %v, consultas = %d", err, f.count())
	}
	// "Hoje" não traz série diária.
	if d, _ := c.Details(context.Background(), "today"); len(d.Daily) != 0 {
		t.Fatalf("hoje não deveria ter série diária: %+v", d.Daily)
	}
	if _, err := c.Details(context.Background(), "1ano"); err != ErrPeriod {
		t.Fatalf("esperava ErrPeriod, veio %v", err)
	}
}

func TestRetryOn429(t *testing.T) {
	f := newFake(t)
	f.fail.Store(1)
	if n, err := client(f, "segredo").Today(context.Background()); err != nil || n != 9 {
		t.Fatalf("deveria tentar de novo após 429: %d %v", n, err)
	}
	f.fail.Store(2)
	_, err := client(f, "segredo").Today(context.Background())
	if err == nil || !strings.Contains(err.Error(), "excesso de consultas") {
		t.Fatalf("erro = %v", err)
	}
}

func TestBadTokenAndPoll(t *testing.T) {
	f := newFake(t)
	c := client(f, "errado")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan Snapshot, 1)
	go c.Poll(ctx, time.Hour, func(s Snapshot) { got <- s })
	select {
	case s := <-got:
		if !s.Enabled || !strings.Contains(s.Error, "unknown token") {
			t.Fatalf("esperava erro de token: %+v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Poll não publicou")
	}
}

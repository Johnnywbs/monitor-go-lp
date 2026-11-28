package analytics

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fakeGoatCounter(t *testing.T, calls *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer segredo" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		start, err1 := time.Parse(time.RFC3339, r.URL.Query().Get("start"))
		end, err2 := time.Parse(time.RFC3339, r.URL.Query().Get("end"))
		if err1 != nil || err2 != nil || !start.Before(end) {
			t.Errorf("intervalo inválido: %s", r.URL.RawQuery)
		}
		days := int(end.Sub(start).Hours()/24 + 0.5)
		switch r.URL.Path {
		case "/api/v0/stats/total":
			// total cresce com o tamanho do intervalo: hoje=3, 7 dias=21, 30 dias=90
			resp := map[string]any{"total": 3 * max(days, 1), "stats": []map[string]any{
				{"day": "2026-11-27", "daily": 4}, {"day": "2026-11-28", "daily": 3},
			}}
			json.NewEncoder(w).Encode(resp)
		case "/api/v0/stats/hits":
			if r.URL.Query().Get("limit") != "5" {
				t.Errorf("limit = %q", r.URL.Query().Get("limit"))
			}
			json.NewEncoder(w).Encode(map[string]any{"hits": []map[string]any{
				{"path": "/monitor-go-lp/", "title": "Sentinela", "count": 42},
			}})
		case "/api/v0/stats/sizes":
			json.NewEncoder(w).Encode(map[string]any{"stats": []map[string]any{
				{"id": "phone", "name": "Phones", "count": 5}, {"id": "pc", "name": "Computer monitors", "count": 2},
			}})
		case "/api/v0/stats/systems", "/api/v0/stats/browsers":
			json.NewEncoder(w).Encode(map[string]any{"stats": []map[string]any{{"name": "Android", "count": 5}}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestMain(m *testing.M) {
	RequestGap = 5 * time.Millisecond // testes rápidos
	m.Run()
}

func TestFetch(t *testing.T) {
	var calls atomic.Int32
	srv := fakeGoatCounter(t, &calls)
	defer srv.Close()

	now := time.Date(2026, 11, 28, 15, 0, 0, 0, time.Local)
	c := &Client{BaseURL: srv.URL, Token: "segredo", HTTP: srv.Client(), Now: func() time.Time { return now }}
	snap, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 7 {
		t.Fatalf("esperava 7 chamadas à API, foram %d", calls.Load())
	}
	if len(snap.Devices) != 2 || snap.Devices[0].Name != "Celular" || snap.Devices[0].Count != 5 || snap.Systems[0].Name != "Android" {
		t.Fatalf("dispositivos: %+v sistemas: %+v", snap.Devices, snap.Systems)
	}
	if snap.Today != 3 || snap.Week != 21 || snap.Month != 90 {
		t.Fatalf("totais: hoje=%d semana=%d mês=%d", snap.Today, snap.Week, snap.Month)
	}
	if len(snap.Daily) != 2 || snap.Daily[1].Count != 3 || len(snap.TopPages) != 1 || snap.TopPages[0].Count != 42 {
		t.Fatalf("snapshot: %+v", snap)
	}
}

func TestBadTokenAndPoll(t *testing.T) {
	var calls atomic.Int32
	srv := fakeGoatCounter(t, &calls)
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Token: "errado", HTTP: srv.Client(), Now: time.Now}
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan Snapshot, 1)
	go c.Poll(ctx, time.Hour, func(s Snapshot) { got <- s })
	select {
	case s := <-got:
		if !s.Enabled || s.Error == "" {
			t.Fatalf("esperava erro de token: %+v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Poll não publicou")
	}
	cancel()
}

func TestErrorMessageFromAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unknown token"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "x", HTTP: srv.Client(), Now: time.Now}
	_, err := c.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown token") || strings.Count(err.Error(), "recusou") != 1 {
		t.Fatalf("erro = %v", err)
	}
}

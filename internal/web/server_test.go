package web

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/monitor"
	"github.com/Johnnywbs/monitor-go-lp/internal/store"
)

func newTestServer(t *testing.T, token string) (*httptest.Server, *monitor.Monitor) {
	st := store.New(10)
	m := monitor.New(monitor.Options{Store: st})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); m.Wait() })
	m.Start(ctx)
	srv := httptest.NewServer(New(st, m, token, nil).Handler())
	t.Cleanup(srv.Close)
	return srv, m
}

func do(t *testing.T, method, url, body, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestAPI(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	srv, _ := newTestServer(t, "segredo")

	if r := do(t, "GET", srv.URL+"/", "", ""); r.StatusCode != 200 {
		t.Fatalf("painel: %d", r.StatusCode)
	}
	body := `{"name":"Alvo","target":"` + target.URL + `","interval":"5s"}`
	if r := do(t, "POST", srv.URL+"/api/services", body, ""); r.StatusCode != 401 {
		t.Fatalf("sem token deveria ser 401, veio %d", r.StatusCode)
	}
	if r := do(t, "POST", srv.URL+"/api/services", body, "segredo"); r.StatusCode != 201 {
		t.Fatalf("criar: %d", r.StatusCode)
	}
	if r := do(t, "POST", srv.URL+"/api/services", body, "segredo"); r.StatusCode != 409 {
		t.Fatalf("duplicado deveria ser 409, veio %d", r.StatusCode)
	}
	if r := do(t, "POST", srv.URL+"/api/services", `{"target":"ftp://x"}`, "segredo"); r.StatusCode != 400 {
		t.Fatalf("inválido deveria ser 400, veio %d", r.StatusCode)
	}
	if r := do(t, "GET", srv.URL+"/api/services/alvo", "", ""); r.StatusCode != 200 {
		t.Fatalf("get: %d", r.StatusCode)
	}
	if r := do(t, "POST", srv.URL+"/api/services/alvo/check", "", "segredo"); r.StatusCode != 202 {
		t.Fatalf("check: %d", r.StatusCode)
	}
	if r := do(t, "DELETE", srv.URL+"/api/services/alvo", "", "segredo"); r.StatusCode != 204 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	if r := do(t, "GET", srv.URL+"/api/services/alvo", "", ""); r.StatusCode != 404 {
		t.Fatalf("depois de remover deveria ser 404, veio %d", r.StatusCode)
	}
}

func TestSSE(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	srv, m := newTestServer(t, "")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Scan() // ": conectado"

	if _, err := m.Add(check.Service{Name: "alvo", Target: target.URL}); err != nil {
		t.Fatal(err)
	}
	for sc.Scan() {
		if sc.Text() == "event: result" {
			return
		}
	}
	t.Fatal("não recebeu evento de resultado via SSE")
}

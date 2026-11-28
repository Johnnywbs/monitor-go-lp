package check

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func svc(t *testing.T, s Service) Service {
	t.Helper()
	if err := s.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return s
}

func TestHTTPChecker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte("tudo certo: Sentinela"))
		case "/erro":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/lento":
			time.Sleep(150 * time.Millisecond)
		case "/travado":
			time.Sleep(2 * time.Second)
		}
	}))
	defer srv.Close()

	ms := func(n int) Duration { return Duration{time.Duration(n) * time.Millisecond} }
	cases := []struct {
		name string
		svc  Service
		want Status
	}{
		{"online", Service{Target: srv.URL + "/ok"}, StatusUp},
		{"contém texto", Service{Target: srv.URL + "/ok", Contains: "Sentinela"}, StatusUp},
		{"texto ausente", Service{Target: srv.URL + "/ok", Contains: "outra coisa"}, StatusDown},
		{"503", Service{Target: srv.URL + "/erro"}, StatusDown},
		{"status esperado", Service{Target: srv.URL + "/erro", ExpectedStatus: 503}, StatusUp},
		{"status diferente", Service{Target: srv.URL + "/ok", ExpectedStatus: 201}, StatusDown},
		{"lento", Service{Target: srv.URL + "/lento", SlowThreshold: ms(50)}, StatusDegraded},
		{"timeout", Service{Target: srv.URL + "/travado", Timeout: ms(100)}, StatusDown},
	}
	c := NewHTTPChecker()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := c.Check(context.Background(), svc(t, tc.svc))
			if r.Status != tc.want {
				t.Fatalf("status = %v, quer %v (erro: %q)", r.Status, tc.want, r.Error)
			}
			if r.CheckedAt.IsZero() || r.ServiceID == "" {
				t.Fatalf("resultado incompleto: %+v", r)
			}
		})
	}
}

func TestTCPChecker(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := ln.Addr().String()

	c := &TCPChecker{}
	if r := c.Check(context.Background(), svc(t, Service{Target: addr})); r.Status != StatusUp {
		t.Fatalf("porta aberta: %v %q", r.Status, r.Error)
	}
	ln.Close()
	if r := c.Check(context.Background(), svc(t, Service{Target: addr})); r.Status != StatusDown {
		t.Fatalf("porta fechada deveria estar offline, veio %v", r.Status)
	}
}

func TestNormalize(t *testing.T) {
	s := Service{Name: "Site do Projeto!", Target: "https://exemplo.com"}
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	if s.ID != "site-do-projeto" || s.Kind != KindHTTP || s.Interval.Duration != DefaultInterval {
		t.Fatalf("padrões incorretos: %+v", s)
	}
	tcp := Service{Target: "github.com:443"}
	if err := tcp.Normalize(); err != nil || tcp.Kind != KindTCP {
		t.Fatalf("deveria inferir TCP: %+v %v", tcp, err)
	}
	for _, bad := range []Service{
		{Target: ""}, {Target: "ftp://x"}, {Kind: KindTCP, Target: "semporta"},
		{Target: "https://x.com", Interval: Duration{time.Second}},
	} {
		if err := bad.Normalize(); err == nil {
			t.Errorf("esperava erro para %+v", bad)
		}
	}
}

func TestDurationJSON(t *testing.T) {
	var d Duration
	for in, want := range map[string]time.Duration{`"1m30s"`: 90 * time.Second, `15`: 15 * time.Second} {
		if err := d.UnmarshalJSON([]byte(in)); err != nil || d.Duration != want {
			t.Errorf("%s -> %v (%v)", in, d.Duration, err)
		}
	}
	if err := d.UnmarshalJSON([]byte(`"abc"`)); err == nil {
		t.Error("esperava erro")
	}
}

func TestSlug(t *testing.T) {
	if got := Slug("API de Demonstração (v2)"); got != "api-de-demonstracao-v2" {
		t.Fatalf("Slug = %q", got)
	}
}

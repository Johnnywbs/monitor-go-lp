package loginapp

import (
	"bytes"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestApp(t *testing.T, failure float64) (*httptest.Server, *bytes.Buffer, *safeBuf) {
	buf := &safeBuf{}
	al := NewAccessLog(buf)
	al.now = func() time.Time { return time.Date(2026, 11, 28, 3, 1, 2, 0, time.FixedZone("", -3*3600)) }
	app := New(Config{
		Users:       map[string]string{"aluno": "aluno123", "admin": "admin123"},
		Admins:      map[string]bool{"admin": true},
		TrustProxy:  true,
		FailureRate: failure,
	}, al)
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)
	return srv, nil, buf
}

// safeBuf é um bytes.Buffer protegido (o servidor escreve de outra goroutine).
type safeBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
func (s *safeBuf) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Split(strings.TrimSpace(s.buf.String()), "\n")
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func post(t *testing.T, c *http.Client, u, ip string, form url.Values) *http.Response {
	req, _ := http.NewRequest("POST", u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func get(t *testing.T, c *http.Client, u, ip string) *http.Response {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestLoginFlowAndLog(t *testing.T) {
	srv, _, buf := newTestApp(t, 0)
	c := client(t)

	if r := post(t, c, srv.URL+"/login", "203.0.113.7", url.Values{"usuario": {"admin"}, "senha": {"errada"}}); r.StatusCode != 401 {
		t.Fatalf("senha errada: %d", r.StatusCode)
	}
	if r := get(t, c, srv.URL+"/painel", "203.0.113.7"); r.StatusCode != 401 {
		t.Fatalf("painel sem login: %d", r.StatusCode)
	}
	if r := post(t, c, srv.URL+"/login", "198.51.100.2", url.Values{"usuario": {"aluno"}, "senha": {"aluno123"}}); r.StatusCode != 303 {
		t.Fatalf("login certo: %d", r.StatusCode)
	}
	if r := get(t, c, srv.URL+"/painel", "198.51.100.2"); r.StatusCode != 200 {
		t.Fatalf("painel logado: %d", r.StatusCode)
	}
	if r := get(t, c, srv.URL+"/admin", "198.51.100.2"); r.StatusCode != 403 {
		t.Fatalf("aluno no admin: %d", r.StatusCode)
	}
	if r := get(t, c, srv.URL+"/wp-login.php", "203.0.113.7"); r.StatusCode != 404 {
		t.Fatalf("inexistente: %d", r.StatusCode)
	}

	lines := buf.lines()
	if len(lines) != 6 {
		t.Fatalf("esperava 6 linhas, veio %d:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	want0 := `203.0.113.7 - - [28/Nov/2026:03:01:02 -0300] "POST /login HTTP/1.1" 401 `
	if !strings.HasPrefix(lines[0], want0) || !strings.HasSuffix(lines[0], `"usuario=admin"`) {
		t.Fatalf("linha de login falho:\n%s", lines[0])
	}
	if !strings.HasPrefix(lines[2], `198.51.100.2 - aluno [`) || !strings.Contains(lines[2], `" 303 `) {
		t.Fatalf("login certo deveria registrar o usuário:\n%s", lines[2])
	}
	if !strings.HasPrefix(lines[4], `198.51.100.2 - aluno [`) || !strings.Contains(lines[4], `"GET /admin HTTP/1.1" 403`) {
		t.Fatalf("admin negado:\n%s", lines[4])
	}
}

func TestAdminAllowed(t *testing.T) {
	srv, _, _ := newTestApp(t, 0)
	c := client(t)
	post(t, c, srv.URL+"/login", "1.2.3.4", url.Values{"usuario": {"admin"}, "senha": {"admin123"}})
	if r := get(t, c, srv.URL+"/admin", "1.2.3.4"); r.StatusCode != 200 {
		t.Fatalf("admin: %d", r.StatusCode)
	}
}

func TestRelatorioFails(t *testing.T) {
	srv, _, _ := newTestApp(t, 1) // sempre falha
	c := client(t)
	post(t, c, srv.URL+"/login", "1.2.3.4", url.Values{"usuario": {"aluno"}, "senha": {"aluno123"}})
	if r := get(t, c, srv.URL+"/relatorio", "1.2.3.4"); r.StatusCode != 500 {
		t.Fatalf("relatorio: %d", r.StatusCode)
	}
}

func TestLogInjectionIsNeutralized(t *testing.T) {
	srv, _, buf := newTestApp(t, 0)
	evil := "x\" 200 0 \"-\" \"-\"\n10.0.0.1 - admin [01/Jan/2026:00:00:00 +0000] \"GET /admin HTTP/1.1\" 200"
	post(t, client(t), srv.URL+"/login", "5.6.7.8", url.Values{"usuario": {evil}, "senha": {"x"}})
	lines := buf.lines()
	if len(lines) != 1 {
		t.Fatalf("usuário malicioso criou %d linhas:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	if strings.Count(lines[0], `"`) != 8 { // método/caminho, referer, navegador, usuario= : 4 pares
		t.Fatalf("aspas extras na linha:\n%s", lines[0])
	}
}

func TestClientIPWithoutTrustProxy(t *testing.T) {
	app := New(Config{}, NewAccessLog(&safeBuf{}))
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.9:5555"
	r.Header.Set("X-Forwarded-For", "6.6.6.6")
	if ip := app.clientIP(r); ip != "192.0.2.9" {
		t.Fatalf("sem TrustProxy deveria ignorar X-Forwarded-For: %s", ip)
	}
}

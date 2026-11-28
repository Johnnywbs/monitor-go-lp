package logwatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	line := `203.0.113.7 - - [28/Nov/2026:03:01:02 -0300] "POST /login?next=%2Fpainel HTTP/1.1" 401 1523 "-" "curl/8.5.0" "usuario=admin"`
	e, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if e.IP != "203.0.113.7" || e.Method != "POST" || e.Path != "/login" || e.Status != 401 || e.Bytes != 1523 ||
		e.Attempted != "admin" || e.User != "" || e.UserAgent != "curl/8.5.0" || e.Time.Hour() != 3 {
		t.Fatalf("entrada: %+v", e)
	}

	// Formato do nginx sem o campo extra, com usuário autenticado e aspas escapadas.
	e, err = Parse(`10.0.0.1 - aluno [28/Nov/2026:03:01:02 +0000] "GET /admin HTTP/1.1" 403 12 "-" "Mozilla \"teste\""`)
	if err != nil || e.User != "aluno" || e.Status != 403 || e.UserAgent != `Mozilla "teste"` {
		t.Fatalf("nginx: %+v %v", e, err)
	}
	// Common Log Format (sem referer e navegador) e bytes "-".
	if e, err := Parse(`10.0.0.1 - - [28/Nov/2026:03:01:02 +0000] "GET / HTTP/1.0" 304 -`); err != nil || e.Status != 304 {
		t.Fatalf("common: %+v %v", e, err)
	}
	for _, bad := range []string{"", "lixo", `1.2.3.4 - - [data inválida] "GET / HTTP/1.1" 200 1`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("deveria rejeitar %q", bad)
		}
	}
}

// collect lê linhas do channel até ficar quieto por d.
func collect(ch <-chan string, d time.Duration) []string {
	var out []string
	for {
		select {
		case l := <-ch:
			out = append(out, l)
		case <-time.After(d):
			return out
		}
	}
}

func appendFile(t *testing.T, path, s string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

func TestTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	appendFile(t, path, "antiga\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan string, 100)
	go Tail(ctx, path, false, 10*time.Millisecond, ch, func(string) {})
	time.Sleep(50 * time.Millisecond)

	appendFile(t, path, "um\ndo")     // "do" ainda incompleta
	appendFile(t, path, "is\ntres\n") // completa "dois"
	if got := collect(ch, 150*time.Millisecond); strings.Join(got, ",") != "um,dois,tres" {
		t.Fatalf("crescendo: %v (a linha antiga deveria ser ignorada)", got)
	}

	os.WriteFile(path, []byte("depois-de-zerar\n"), 0o644) // truncamento
	if got := collect(ch, 150*time.Millisecond); strings.Join(got, ",") != "depois-de-zerar" {
		t.Fatalf("truncado: %v", got)
	}

	os.Rename(path, path+".1") // rotação: arquivo novo no lugar
	appendFile(t, path, "arquivo-novo\n")
	if got := collect(ch, 200*time.Millisecond); strings.Join(got, ",") != "arquivo-novo" {
		t.Fatalf("rotação: %v", got)
	}
}

func TestTailFileCreatedLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ainda-nao-existe.log")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan string, 10)
	statuses := make(chan string, 10)
	go Tail(ctx, path, false, 10*time.Millisecond, ch, func(s string) {
		select {
		case statuses <- s:
		default:
		}
	})
	if s := <-statuses; !strings.Contains(s, "não existe") {
		t.Fatalf("status = %q", s)
	}
	appendFile(t, path, "primeira\n")
	if got := collect(ch, 150*time.Millisecond); len(got) != 1 || got[0] != "primeira" {
		t.Fatalf("arquivo criado depois deve ser lido desde o início: %v", got)
	}
}

func src() Source {
	s := Source{Name: "login", Path: "x"}
	s.Normalize()
	return s
}

func entry(t0 time.Time, sec int, ip, method, path string, status int, attempted string) Entry {
	return Entry{IP: ip, Time: t0.Add(time.Duration(sec) * time.Second), Method: method, Path: path, Status: status, Attempted: attempted}
}

func TestBruteForceRule(t *testing.T) {
	a := NewAnalyzer(src())
	t0 := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	var got []Finding
	for i := 0; i < 4; i++ {
		got = append(got, a.Observe(entry(t0, i*10, "6.6.6.6", "POST", "/login", 401, "admin"))...)
	}
	// IP diferente não soma; login certo também não.
	got = append(got, a.Observe(entry(t0, 41, "7.7.7.7", "POST", "/login", 401, "aluno"))...)
	got = append(got, a.Observe(entry(t0, 42, "6.6.6.6", "POST", "/login", 303, "admin"))...)
	if len(got) != 0 {
		t.Fatalf("ainda abaixo do limite: %+v", got)
	}
	got = a.Observe(entry(t0, 50, "6.6.6.6", "POST", "/login", 401, "root"))
	if len(got) != 1 || got[0].Rule != RuleBruteForce || got[0].IP != "6.6.6.6" ||
		!strings.Contains(got[0].Message, "5 logins falhos") || !strings.Contains(got[0].Message, "admin, root") {
		t.Fatalf("5ª falha deveria alertar: %+v", got)
	}
	if got := a.Observe(entry(t0, 55, "6.6.6.6", "POST", "/login", 401, "admin")); len(got) != 0 {
		t.Fatalf("não deve repetir dentro do intervalo: %+v", got)
	}
	// Depois do intervalo sem repetição (10 min) e com novas falhas, alerta de novo.
	for i := 0; i < 4; i++ {
		a.Observe(entry(t0, 660+i, "6.6.6.6", "POST", "/login", 401, "admin"))
	}
	if got := a.Observe(entry(t0, 665, "6.6.6.6", "POST", "/login", 401, "admin")); len(got) != 1 {
		t.Fatalf("deveria alertar de novo após o intervalo: %+v", got)
	}
}

func TestBruteForceWindow(t *testing.T) {
	a := NewAnalyzer(src())
	t0 := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ { // 5 falhas, mas espaçadas de 2 min: nunca 5 dentro de 5 min
		if got := a.Observe(entry(t0, i*120, "6.6.6.6", "POST", "/login", 401, "admin")); len(got) != 0 {
			t.Fatalf("falhas espaçadas não deveriam alertar: %+v", got)
		}
	}
}

func TestDeniedRule(t *testing.T) {
	a := NewAnalyzer(src())
	t0 := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	paths := []string{"/admin", "/wp-login.php", "/.env", "/painel", "/phpmyadmin"}
	var got []Finding
	for i := 0; i < 10; i++ {
		status := []int{401, 403, 404}[i%3]
		got = a.Observe(entry(t0, i, "9.9.9.9", "GET", paths[i%len(paths)], status, ""))
		if i < 9 && len(got) != 0 {
			t.Fatalf("alertou cedo demais (%d): %+v", i, got)
		}
	}
	if len(got) != 1 || got[0].Rule != RuleDenied || !strings.Contains(got[0].Message, "/wp-login.php") {
		t.Fatalf("10º acesso negado deveria alertar: %+v", got)
	}
}

func TestIgnoredPaths(t *testing.T) {
	a := NewAnalyzer(src())
	t0 := time.Now()
	for i := 0; i < 30; i++ {
		a.Observe(entry(t0, 0, "127.0.0.1", "GET", "/health", 503, ""))
	}
	if st := a.Snapshot(t0); st.Requests != 0 || st.ServerErrors != 0 || st.Lines != 30 {
		t.Fatalf("/health deveria ser ignorado: %+v", st)
	}
}

func TestErrorRateRule(t *testing.T) {
	a := NewAnalyzer(src())
	t0 := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	var fired, resolved []Finding
	obs := func(sec, status int, path string) {
		for _, f := range a.Observe(entry(t0, sec, "1.1.1.1", "GET", path, status, "")) {
			if f.Resolved {
				resolved = append(resolved, f)
			} else {
				fired = append(fired, f)
			}
		}
	}
	for i := 0; i < 15; i++ { // poucas requisições: abaixo do mínimo, não avalia
		obs(i, 500, "/relatorio")
	}
	if len(fired) != 0 {
		t.Fatalf("abaixo do mínimo de requisições: %+v", fired)
	}
	for i := 0; i < 10; i++ {
		obs(20+i, 200, "/painel")
	}
	if len(fired) != 1 || !strings.Contains(fired[0].Message, "/relatorio") {
		t.Fatalf("taxa alta deveria alertar uma vez: %+v", fired)
	}
	// Muitas requisições boas depois de 6 min: a janela esquece os erros e normaliza.
	for i := 0; i < 30; i++ {
		obs(400+i, 200, "/painel")
	}
	if len(resolved) != 1 || len(fired) != 1 {
		t.Fatalf("deveria normalizar uma vez: disparos=%d normalizações=%d", len(fired), len(resolved))
	}
}

func TestSnapshot(t *testing.T) {
	a := NewAnalyzer(src())
	now := time.Now()
	a.Observe(entry(now, -10, "6.6.6.6", "POST", "/login", 401, "admin"))
	a.Observe(entry(now, -9, "6.6.6.6", "GET", "/admin", 401, ""))
	a.Observe(entry(now, -8, "1.1.1.1", "GET", "/painel", 200, ""))
	a.Invalid()
	st := a.Snapshot(now)
	if st.Requests != 3 || st.FailedLogins != 1 || st.Denied != 1 || st.ClientErrors != 2 || st.Invalid != 1 || st.Lines != 4 {
		t.Fatalf("contagens: %+v", st)
	}
	if len(st.PerMinute) != 30 || len(st.TopIPs) != 1 || st.TopIPs[0].IP != "6.6.6.6" || len(st.Recent) != 2 || st.Recent[0].Path != "/admin" {
		t.Fatalf("snapshot: %+v", st)
	}
}

func TestWatchEndToEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	s := src()
	s.Path = path
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	findings := make(chan Finding, 10)
	stats := make(chan Stats, 100)
	go Watch(ctx, s, 20*time.Millisecond, func(f Finding) { findings <- f }, func(st Stats) { stats <- st })

	time.Sleep(50 * time.Millisecond)
	now := time.Now().Format(timeLayout)
	for i := 0; i < 5; i++ {
		appendFile(t, path, fmt.Sprintf("6.6.6.6 - - [%s] \"POST /login HTTP/1.1\" 401 10 \"-\" \"bot\" \"usuario=admin\"\n", now))
	}
	appendFile(t, path, "linha quebrada\n")
	select {
	case f := <-findings:
		if f.Rule != RuleBruteForce {
			t.Fatalf("achado: %+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ataque não detectado")
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case st := <-stats:
			if st.FailedLogins == 5 && st.Invalid == 1 {
				return
			}
		case <-deadline:
			t.Fatal("estatísticas não chegaram")
		}
	}
}

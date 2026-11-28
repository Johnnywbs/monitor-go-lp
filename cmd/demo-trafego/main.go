// demo-trafego gera acessos ao sistema de login para a demonstração.
// Os IPs são simulados com o cabeçalho X-Forwarded-For (o sistema de
// login só o aceita com TRUST_PROXY=1) e vêm de faixas reservadas para
// documentação (198.51.100.0/24 e 203.0.113.0/24).
//
//	go run ./cmd/demo-trafego -modo normal         # visitantes comuns
//	go run ./cmd/demo-trafego -modo ataque-senha   # um IP errando a senha
//	go run ./cmd/demo-trafego -modo varredura      # um IP tentando áreas proibidas
//	go run ./cmd/demo-trafego -modo erros          # muitas falhas no /relatorio
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type visitor struct {
	ip     string
	client *http.Client
	base   string
	mu     *sync.Mutex
	codes  map[int]int
}

func newVisitor(base, ip string, mu *sync.Mutex, codes map[int]int) *visitor {
	jar, _ := cookiejar.New(nil)
	return &visitor{ip: ip, base: base, mu: mu, codes: codes, client: &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (v *visitor) do(method, path string, form url.Values) int {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, v.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("X-Forwarded-For", v.ip)
	req.Header.Set("User-Agent", "demo-trafego/1.0")
	resp, err := v.client.Do(req)
	if err != nil {
		log.Printf("%s %s: %v", method, path, err)
		return 0
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	v.mu.Lock()
	v.codes[resp.StatusCode]++
	v.mu.Unlock()
	return resp.StatusCode
}

func pause(min, max time.Duration) { time.Sleep(min + rand.N(max-min)) }

func main() {
	base := flag.String("alvo", "http://localhost:8081", "endereço do sistema de login")
	mode := flag.String("modo", "normal", "normal | ataque-senha | varredura | erros")
	visitors := flag.Int("visitantes", 4, "modo normal: visitantes simultâneos")
	rounds := flag.Int("rodadas", 5, "modo normal: rodadas por visitante")
	flag.Parse()

	var mu sync.Mutex
	codes := map[int]int{}
	start := time.Now()

	switch *mode {
	case "normal":
		// Cada visitante é uma goroutine: entra, navega e sai.
		var wg sync.WaitGroup
		for i := 0; i < *visitors; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v := newVisitor(*base, fmt.Sprintf("198.51.100.%d", 10+i), &mu, codes)
				for r := 0; r < *rounds; r++ {
					v.do("GET", "/login", nil)
					pause(200*time.Millisecond, 800*time.Millisecond)
					v.do("POST", "/login", url.Values{"usuario": {"aluno"}, "senha": {"aluno123"}})
					v.do("GET", "/painel", nil)
					pause(200*time.Millisecond, 800*time.Millisecond)
					if rand.IntN(3) == 0 {
						v.do("GET", "/relatorio", nil)
					}
					if rand.IntN(6) == 0 { // de vez em quando alguém erra a senha
						v.do("POST", "/logout", nil)
						v.do("POST", "/login", url.Values{"usuario": {"aluno"}, "senha": {"aluno12"}})
					}
					v.do("POST", "/logout", nil)
					pause(300*time.Millisecond, time.Second)
				}
			}()
		}
		wg.Wait()

	case "ataque-senha":
		v := newVisitor(*base, "203.0.113.66", &mu, codes)
		users := []string{"admin", "admin", "root", "aluno", "admin"}
		passwords := []string{"123456", "admin", "senha", "password", "admin2026", "qwerty", "unb123", "letmein"}
		for i := 0; i < 15; i++ {
			u, p := users[i%len(users)], passwords[i%len(passwords)]
			code := v.do("POST", "/login", url.Values{"usuario": {u}, "senha": {p}})
			fmt.Printf("tentativa %2d: %s / %s -> %d\n", i+1, u, p, code)
			pause(150*time.Millisecond, 400*time.Millisecond)
		}

	case "varredura":
		v := newVisitor(*base, "203.0.113.99", &mu, codes)
		paths := []string{"/admin", "/painel", "/wp-login.php", "/.env", "/phpmyadmin", "/config.php",
			"/backup.zip", "/admin/usuarios", "/relatorio", "/.git/config", "/server-status", "/api/v1/users"}
		for _, p := range paths {
			fmt.Printf("GET %-16s -> %d\n", p, v.do("GET", p, nil))
			pause(100*time.Millisecond, 300*time.Millisecond)
		}

	case "erros":
		v := newVisitor(*base, "198.51.100.42", &mu, codes)
		v.do("POST", "/login", url.Values{"usuario": {"aluno"}, "senha": {"aluno123"}})
		for i := 0; i < 80; i++ {
			v.do("GET", "/relatorio", nil)
			pause(50*time.Millisecond, 150*time.Millisecond)
		}

	default:
		fmt.Fprintln(os.Stderr, "modo inválido: use normal, ataque-senha, varredura ou erros")
		os.Exit(2)
	}

	keys := make([]int, 0, len(codes))
	total := 0
	for k, n := range codes {
		keys = append(keys, k)
		total += n
	}
	sort.Ints(keys)
	parts := []string{}
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d×%d", codes[k], k))
	}
	fmt.Printf("\n%d requisições em %s (%s)\n", total, time.Since(start).Round(100*time.Millisecond), strings.Join(parts, ", "))
}

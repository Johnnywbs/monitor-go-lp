// Package loginapp é um sistema de login simples usado para gerar logs
// de acesso reais (logins certos e errados, acessos não autorizados,
// erros) que o Sentinela monitora.
//
// Não é um sistema de produção: os usuários ficam em memória e servem
// apenas para a demonstração.
package loginapp

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"html/template"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configura o sistema.
type Config struct {
	Users       map[string]string // usuário -> senha
	Admins      map[string]bool   // usuários com acesso a /admin
	TrustProxy  bool              // usar X-Forwarded-For como IP do cliente
	FailureRate float64           // fração de falhas (500) em /relatorio
	SessionTTL  time.Duration
}

// App guarda o estado do sistema de login.
type App struct {
	cfg      Config
	log      *AccessLog
	passHash map[string][32]byte

	mu       sync.Mutex
	sessions map[string]session
}

type session struct {
	user    string
	expires time.Time
}

// reqInfo é preenchido pelos handlers e lido pelo middleware de log.
type reqInfo struct {
	user      string
	attempted string
}

type ctxKey struct{}

// New cria o sistema.
func New(cfg Config, log *AccessLog) *App {
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = time.Hour
	}
	a := &App{cfg: cfg, log: log, passHash: map[string][32]byte{}, sessions: map[string]session{}}
	for u, p := range cfg.Users {
		a.passHash[u] = sha256.Sum256([]byte(p))
	}
	return a
}

// ParseUsers lê "aluno:aluno123,admin:admin123".
func ParseUsers(s string) map[string]string {
	users := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		if u, p, ok := strings.Cut(strings.TrimSpace(pair), ":"); ok && u != "" {
			users[u] = p
		}
	}
	return users
}

// Handler monta as rotas, envolvidas pelo middleware de log.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /painel", a.requireUser(a.painel))
	mux.HandleFunc("GET /admin", a.requireUser(a.admin))
	mux.HandleFunc("GET /relatorio", a.requireUser(a.relatorio))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		a.message(w, r, http.StatusNotFound, "Página não encontrada", "O endereço "+r.URL.Path+" não existe.")
	})
	return a.logRequests(mux)
}

// logRequests registra cada requisição depois de atendida.
func (a *App) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqInfo{}
		if user, ok := a.currentUser(r); ok {
			info.user = user
		}
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, info)))
		a.log.Write(Entry{
			IP: a.clientIP(r), User: info.user, Method: r.Method, Path: r.URL.RequestURI(), Proto: r.Proto,
			Status: rec.status, Bytes: rec.bytes, Referer: r.Referer(), UserAgent: r.UserAgent(), Attempted: info.attempted,
		})
	})
}

func infoOf(r *http.Request) *reqInfo {
	if i, ok := r.Context().Value(ctxKey{}).(*reqInfo); ok {
		return i
	}
	return &reqInfo{}
}

// clientIP usa X-Forwarded-For só se TrustProxy estiver ligado (atrás
// de um proxy confiável, ou na demonstração para simular IPs).
func (a *App) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ip, _, _ := strings.Cut(xff, ",")
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
				return parsed.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// checkPassword compara em tempo constante (não vaza, pelo tempo de
// resposta, quantos caracteres estavam certos).
func (a *App) checkPassword(user, pass string) bool {
	want, ok := a.passHash[user]
	got := sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1 && ok
}

func newToken() string {
	b := make([]byte, 32)
	crand.Read(b)
	return hex.EncodeToString(b)
}

func (a *App) currentUser(r *http.Request) (string, bool) {
	c, err := r.Cookie("sessao")
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || time.Now().After(s.expires) {
		delete(a.sessions, c.Value)
		return "", false
	}
	return s.user, true
}

// requireUser é um middleware: sem sessão válida, responde 401.
func (a *App) requireUser(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := a.currentUser(r)
		if !ok {
			a.message(w, r, http.StatusUnauthorized, "Acesso não autorizado", "Faça login para acessar esta página.")
			return
		}
		next(w, r, user)
	}
}

// ---------- handlers ----------

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.currentUser(r); ok {
		http.Redirect(w, r, "/painel", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "login", map[string]any{})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	user := strings.TrimSpace(r.FormValue("usuario"))
	pass := r.FormValue("senha")
	infoOf(r).attempted = user
	if user == "" || !a.checkPassword(user, pass) {
		render(w, http.StatusUnauthorized, "login", map[string]any{"Erro": "Usuário ou senha inválidos.", "Usuario": user})
		return
	}
	token := newToken()
	a.mu.Lock()
	a.sessions[token] = session{user: user, expires: time.Now().Add(a.cfg.SessionTTL)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "sessao", Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(a.cfg.SessionTTL.Seconds())})
	infoOf(r).user = user
	http.Redirect(w, r, "/painel", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sessao"); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "sessao", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) painel(w http.ResponseWriter, r *http.Request, user string) {
	render(w, http.StatusOK, "painel", map[string]any{"Usuario": user, "Admin": a.cfg.Admins[user]})
}

func (a *App) admin(w http.ResponseWriter, r *http.Request, user string) {
	if !a.cfg.Admins[user] {
		a.message(w, r, http.StatusForbidden, "Acesso negado", "Sua conta não tem permissão para a área administrativa.")
		return
	}
	a.mu.Lock()
	n := len(a.sessions)
	a.mu.Unlock()
	a.message(w, r, http.StatusOK, "Área administrativa", "Sessões ativas: "+strconv.Itoa(n)+".")
}

// relatorio simula uma funcionalidade instável: falha (500) numa fração
// das vezes, para demonstrar o alerta de taxa de erros.
func (a *App) relatorio(w http.ResponseWriter, r *http.Request, user string) {
	if rand.Float64() < a.cfg.FailureRate {
		a.message(w, r, http.StatusInternalServerError, "Erro interno", "Não foi possível gerar o relatório. Tente novamente.")
		return
	}
	a.message(w, r, http.StatusOK, "Relatório", "Relatório gerado com sucesso.")
}

func (a *App) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	_, logged := a.currentUser(r)
	render(w, status, "mensagem", map[string]any{"Titulo": title, "Texto": text, "Logado": logged, "Codigo": status})
}

// ---------- páginas ----------

func render(w http.ResponseWriter, status int, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}

var pages = template.Must(template.New("").Parse(`
{{define "head"}}<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sistema de login · demonstração</title>
<style>
 body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f2ee;font:16px/1.5 system-ui,sans-serif;color:#1b1f24}
 .box{background:#fff;border:1px solid #e4e1da;border-radius:10px;padding:32px;width:min(380px,92vw)}
 h1{font-size:22px;margin:0 0 6px} p{color:#5b6570;margin:0 0 18px}
 label{display:block;font-size:14px;margin:12px 0 4px} input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c9c4b8;border-radius:6px;font:inherit}
 button,.btn{display:inline-block;margin-top:18px;padding:10px 16px;border:0;border-radius:6px;background:#1b1f24;color:#fff;font:inherit;cursor:pointer;text-decoration:none}
 .erro{background:#fde8e8;color:#9b1c1c;padding:10px;border-radius:6px;font-size:14px} .code{font-family:ui-monospace,monospace;color:#9aa4ad;font-size:13px}
 nav a{margin-right:14px;color:#007d9c}
</style></head><body><div class="box">{{end}}
{{define "foot"}}</div></body></html>{{end}}

{{define "login"}}{{template "head"}}
<h1>Entrar</h1><p>Sistema de demonstração monitorado pelo Sentinela.</p>
{{with .Erro}}<div class="erro">{{.}}</div>{{end}}
<form method="post" action="/login">
 <label for="u">Usuário</label><input id="u" name="usuario" value="{{.Usuario}}" autocomplete="username" required>
 <label for="s">Senha</label><input id="s" name="senha" type="password" autocomplete="current-password" required>
 <button type="submit">Entrar</button>
</form>{{template "foot"}}{{end}}

{{define "painel"}}{{template "head"}}
<h1>Olá, {{.Usuario}}</h1><p>Você está logado.</p>
<nav><a href="/relatorio">Gerar relatório</a>{{if .Admin}}<a href="/admin">Administração</a>{{end}}</nav>
<form method="post" action="/logout"><button type="submit">Sair</button></form>{{template "foot"}}{{end}}

{{define "mensagem"}}{{template "head"}}
<div class="code">{{.Codigo}}</div><h1>{{.Titulo}}</h1><p>{{.Texto}}</p>
{{if .Logado}}<a class="btn" href="/painel">Voltar ao painel</a>{{else}}<a class="btn" href="/login">Ir para o login</a>{{end}}
{{template "foot"}}{{end}}
`))

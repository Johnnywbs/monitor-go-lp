// Package logwatch lê logs de acesso enquanto eles são escritos e
// detecta padrões de ataque e de erro, no estilo do que sistemas maiores
// fazem com ferramentas como fail2ban, Loki ou ELK.
//
// Fluxo (cada seta é um channel):
//
//	goroutine Tail (lê o arquivo) ──linhas──> goroutine Watch (interpreta,
//	analisa) ──> alertas e estatísticas para o painel
package logwatch

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Entry é uma linha do log já interpretada.
type Entry struct {
	IP        string    `json:"ip"`
	User      string    `json:"user,omitempty"` // usuário autenticado
	Time      time.Time `json:"time"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Status    int       `json:"status"`
	Bytes     int64     `json:"bytes"`
	UserAgent string    `json:"user_agent,omitempty"`
	Attempted string    `json:"attempted,omitempty"` // usuário digitado no login
}

// ErrInvalid indica linha fora do formato esperado.
var ErrInvalid = errors.New("linha fora do formato Combined Log Format")

// Combined Log Format (nginx/Apache), com campos extras opcionais no fim:
//
//	IP ident usuário [data] "MÉTODO caminho protocolo" código bytes "referer" "navegador" "chave=valor"...
var combined = regexp.MustCompile(
	`^(\S+) \S+ (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)` + // obrigatórios
		`(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?` + // referer e navegador (opcionais)
		`((?: "(?:[^"\\]|\\.)*")*)\s*$`) // campos extras

var extraField = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

const timeLayout = "02/Jan/2006:15:04:05 -0700"

// Parse interpreta uma linha.
func Parse(line string) (Entry, error) {
	m := combined.FindStringSubmatch(line)
	if m == nil {
		return Entry{}, ErrInvalid
	}
	t, err := time.Parse(timeLayout, m[3])
	if err != nil {
		return Entry{}, ErrInvalid
	}
	status, _ := strconv.Atoi(m[5])
	var size int64
	if m[6] != "-" {
		size, _ = strconv.ParseInt(m[6], 10, 64)
	}
	e := Entry{IP: m[1], Time: t, Status: status, Bytes: size, UserAgent: unquote(m[8])}
	if m[2] != "-" {
		e.User = m[2]
	}

	// "GET /admin?x=1 HTTP/1.1" -> método e caminho (sem a query string)
	req := strings.Fields(unquote(m[4]))
	if len(req) >= 2 {
		e.Method = req[0]
		e.Path, _, _ = strings.Cut(req[1], "?")
	} else {
		e.Path = unquote(m[4])
	}

	for _, f := range extraField.FindAllStringSubmatch(m[9], -1) {
		if k, v, ok := strings.Cut(unquote(f[1]), "="); ok && k == "usuario" {
			e.Attempted = v
		}
	}
	return e, nil
}

func unquote(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

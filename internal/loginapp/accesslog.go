package loginapp

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AccessLog grava uma linha por requisição no formato "Combined Log
// Format" (o padrão do nginx e do Apache), com um campo extra opcional
// no fim para o usuário digitado na tentativa de login:
//
//	203.0.113.7 - - [28/Nov/2026:03:01:02 -0300] "POST /login HTTP/1.1" 401 512 "-" "curl/8.5" "usuario=admin"
//
// Esse é o arquivo que o Sentinela lê para detectar ataques.
type AccessLog struct {
	mu  sync.Mutex
	out io.Writer
	now func() time.Time
}

// NewAccessLog cria um log que escreve em out (pode ser um io.MultiWriter
// com arquivo e terminal).
func NewAccessLog(out io.Writer) *AccessLog {
	return &AccessLog{out: out, now: time.Now}
}

// Entry são os dados de uma requisição já atendida.
type Entry struct {
	IP        string
	User      string // usuário autenticado ("" se nenhum)
	Method    string
	Path      string
	Proto     string
	Status    int
	Bytes     int64
	Referer   string
	UserAgent string
	Attempted string // usuário digitado no login ("" se não for login)
}

// Write formata e grava a linha. O mutex garante que linhas de
// requisições simultâneas não se misturem.
func (l *AccessLog) Write(e Entry) {
	line := fmt.Sprintf("%s - %s [%s] \"%s %s %s\" %d %d \"%s\" \"%s\"",
		dash(cleanToken(e.IP)), dash(cleanToken(e.User)), l.now().Format("02/Jan/2006:15:04:05 -0700"),
		cleanToken(e.Method), cleanQuoted(e.Path), cleanToken(e.Proto), e.Status, e.Bytes,
		dash(cleanQuoted(e.Referer)), dash(cleanQuoted(e.UserAgent)))
	if e.Attempted != "" {
		line += fmt.Sprintf(" \"usuario=%s\"", cleanToken(e.Attempted))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.out, line)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cleanToken mantém só caracteres seguros para campos sem aspas
// (IP, usuário, método). Impede que alguém digite um "usuário" com
// espaços, aspas ou quebra de linha e forje linhas falsas no log.
func cleanToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '@', r == ':', r == '/':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

// cleanQuoted escapa aspas, barras e caracteres de controle de campos
// que ficam entre aspas (endereço, referer, navegador).
func cleanQuoted(s string) string {
	if len(s) > 512 {
		s = s[:512]
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// recorder captura o código e o tamanho da resposta para o log.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

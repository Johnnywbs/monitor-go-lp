package logwatch

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/check"
)

// Source configura um log monitorado (seção "logs" do config.json).
type Source struct {
	Name        string         `json:"name"`
	Path        string         `json:"path"`
	LoginPath   string         `json:"login_path,omitempty"`   // padrão "/login"
	IgnorePaths []string       `json:"ignore_paths,omitempty"` // padrão ["/health"]
	FromStart   bool           `json:"from_start,omitempty"`   // ler o que já estava no arquivo
	Window      check.Duration `json:"window,omitempty"`       // janela das regras (padrão 5m)
	Cooldown    check.Duration `json:"cooldown,omitempty"`     // sem repetir alerta por (padrão 10m)

	FailedLogins     int     `json:"failed_logins,omitempty"`      // logins falhos do mesmo IP (padrão 5)
	Denied           int     `json:"denied,omitempty"`             // 401/403/404 do mesmo IP (padrão 10)
	ErrorRatePct     float64 `json:"error_rate_pct,omitempty"`     // % de respostas 5xx (padrão 10)
	ErrorMinRequests int     `json:"error_min_requests,omitempty"` // mínimo de requisições (padrão 20)
}

// Normalize valida e aplica os padrões.
func (s *Source) Normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Path == "" {
		return fmt.Errorf("log %q: caminho (path) é obrigatório", s.Name)
	}
	if s.Name == "" {
		s.Name = s.Path
	}
	if s.LoginPath == "" {
		s.LoginPath = "/login"
	}
	if s.IgnorePaths == nil {
		s.IgnorePaths = []string{"/health"}
	}
	if s.Window.Duration == 0 {
		s.Window.Duration = 5 * time.Minute
	}
	if s.Cooldown.Duration == 0 {
		s.Cooldown.Duration = 10 * time.Minute
	}
	if s.FailedLogins == 0 {
		s.FailedLogins = 5
	}
	if s.Denied == 0 {
		s.Denied = 10
	}
	if s.ErrorRatePct == 0 {
		s.ErrorRatePct = 10
	}
	if s.ErrorMinRequests == 0 {
		s.ErrorMinRequests = 20
	}
	return nil
}

// Rule identifica a regra que gerou um achado.
type Rule string

const (
	RuleBruteForce Rule = "ataque-senha"
	RuleDenied     Rule = "acessos-negados"
	RuleErrors     Rule = "erros-servidor"
)

// Finding é um achado das regras, transformado em alerta pelo Sentinela.
type Finding struct {
	Source   string    `json:"source"`
	Rule     Rule      `json:"rule"`
	Resolved bool      `json:"resolved"` // true = situação voltou ao normal
	IP       string    `json:"ip,omitempty"`
	Message  string    `json:"message"`
	At       time.Time `json:"at"`
}

// event é uma requisição com problema, guardada por até statsSpan.
type event struct {
	t      time.Time
	ip     string
	kind   string // "login", "negado", "erro"
	path   string
	user   string // usuário tentado (login) ou autenticado
	status int
}

// minute agrega as requisições de um minuto.
type minute struct {
	Start     time.Time `json:"start"`
	Total     int       `json:"total"`
	ClientErr int       `json:"client_err"` // 4xx
	ServerErr int       `json:"server_err"` // 5xx
}

const statsSpan = 30 * time.Minute

// Analyzer aplica as regras a uma sequência de entradas. Não é seguro
// para uso concorrente: só a goroutine de Watch o usa.
type Analyzer struct {
	src       Source
	events    []event  // problemas dos últimos 30 min, em ordem
	minutes   []minute // requisições por minuto, últimos 30 min
	recent    []Entry  // últimas requisições com problema
	lastAlert map[string]time.Time
	errActive bool
	lines     int
	invalid   int
	lastEntry time.Time
}

// NewAnalyzer cria um analisador para a fonte (já normalizada).
func NewAnalyzer(src Source) *Analyzer {
	return &Analyzer{src: src, lastAlert: map[string]time.Time{}}
}

func (a *Analyzer) ignored(path string) bool {
	for _, p := range a.src.IgnorePaths {
		if path == p {
			return true
		}
	}
	return false
}

// Invalid registra uma linha que não pôde ser interpretada.
func (a *Analyzer) Invalid() { a.lines++; a.invalid++ }

// Observe registra uma entrada e devolve os achados (zero ou mais).
func (a *Analyzer) Observe(e Entry) []Finding {
	a.lines++
	if e.Time.After(a.lastEntry) {
		a.lastEntry = e.Time
	}
	if a.ignored(e.Path) {
		return nil
	}
	a.prune(e.Time)
	a.countMinute(e)

	var kind string
	switch {
	case e.Method == "POST" && e.Path == a.src.LoginPath && e.Status == 401:
		kind = "login"
	case e.Status == 401 || e.Status == 403 || e.Status == 404:
		kind = "negado"
	case e.Status >= 500:
		kind = "erro"
	}
	if kind != "" {
		user := e.Attempted
		if user == "" {
			user = e.User
		}
		a.events = append(a.events, event{t: e.Time, ip: e.IP, kind: kind, path: e.Path, user: user, status: e.Status})
		a.recent = append(a.recent, e)
		if len(a.recent) > 20 {
			a.recent = a.recent[len(a.recent)-20:]
		}
	}

	var out []Finding
	switch kind {
	case "login":
		out = append(out, a.checkBruteForce(e)...)
	case "negado":
		out = append(out, a.checkDenied(e)...)
	}
	out = append(out, a.checkErrorRate(e.Time)...)
	return out
}

// prune descarta o que saiu da janela de 30 minutos.
func (a *Analyzer) prune(now time.Time) {
	cut := now.Add(-statsSpan)
	i := sort.Search(len(a.events), func(i int) bool { return a.events[i].t.After(cut) })
	a.events = a.events[i:]
	j := 0
	for j < len(a.minutes) && !a.minutes[j].Start.After(cut.Add(-time.Minute)) {
		j++
	}
	a.minutes = a.minutes[j:]
}

func (a *Analyzer) countMinute(e Entry) {
	start := e.Time.Truncate(time.Minute)
	if n := len(a.minutes); n == 0 || a.minutes[n-1].Start.Before(start) {
		a.minutes = append(a.minutes, minute{Start: start})
	}
	m := &a.minutes[len(a.minutes)-1]
	if m.Start.After(start) { // linha atrasada: procura o minuto certo
		for i := range a.minutes {
			if a.minutes[i].Start.Equal(start) {
				m = &a.minutes[i]
			}
		}
	}
	m.Total++
	switch {
	case e.Status >= 500:
		m.ServerErr++
	case e.Status >= 400:
		m.ClientErr++
	}
}

// inWindow percorre os eventos da janela das regras, do mais novo ao mais antigo.
func (a *Analyzer) inWindow(now time.Time, f func(event)) {
	cut := now.Add(-a.src.Window.Duration)
	for i := len(a.events) - 1; i >= 0 && a.events[i].t.After(cut); i-- {
		f(a.events[i])
	}
}

// cooled informa se a regra pode alertar de novo para essa chave.
func (a *Analyzer) cooled(key string, now time.Time) bool {
	last, ok := a.lastAlert[key]
	if ok && now.Sub(last) < a.src.Cooldown.Duration {
		return false
	}
	a.lastAlert[key] = now
	return true
}

func (a *Analyzer) checkBruteForce(e Entry) []Finding {
	n := 0
	users := map[string]bool{}
	a.inWindow(e.Time, func(ev event) {
		if ev.kind == "login" && ev.ip == e.IP {
			n++
			if ev.user != "" {
				users[ev.user] = true
			}
		}
	})
	if n < a.src.FailedLogins || !a.cooled(string(RuleBruteForce)+e.IP, e.Time) {
		return nil
	}
	return []Finding{{
		Source: a.src.Name, Rule: RuleBruteForce, IP: e.IP, At: e.Time,
		Message: fmt.Sprintf("possível ataque de senha: %d logins falhos do IP %s em %s (usuários tentados: %s)",
			n, e.IP, fmtDur(a.src.Window.Duration), joinSet(users, 5)),
	}}
}

func (a *Analyzer) checkDenied(e Entry) []Finding {
	n := 0
	paths := map[string]bool{}
	a.inWindow(e.Time, func(ev event) {
		if ev.kind == "negado" && ev.ip == e.IP {
			n++
			paths[ev.path] = true
		}
	})
	if n < a.src.Denied || !a.cooled(string(RuleDenied)+e.IP, e.Time) {
		return nil
	}
	return []Finding{{
		Source: a.src.Name, Rule: RuleDenied, IP: e.IP, At: e.Time,
		Message: fmt.Sprintf("IP %s teve %d acessos negados em %s, tentando: %s",
			e.IP, n, fmtDur(a.src.Window.Duration), joinSet(paths, 5)),
	}}
}

// checkErrorRate usa os minutos da janela. Dispara acima do limite e só
// considera normalizado abaixo da metade dele, para não oscilar.
func (a *Analyzer) checkErrorRate(now time.Time) []Finding {
	total, errs := a.windowTotals(now)
	if total < a.src.ErrorMinRequests && !a.errActive {
		return nil
	}
	pct := 0.0
	if total > 0 {
		pct = 100 * float64(errs) / float64(total)
	}
	switch {
	case !a.errActive && pct >= a.src.ErrorRatePct:
		a.errActive = true
		top := ""
		counts := map[string]int{}
		a.inWindow(now, func(ev event) {
			if ev.kind == "erro" {
				counts[ev.path]++
				if counts[ev.path] > counts[top] {
					top = ev.path
				}
			}
		})
		msg := fmt.Sprintf("%.0f%% das requisições com erro do servidor (%d de %d em %s)", pct, errs, total, fmtDur(a.src.Window.Duration))
		if top != "" {
			msg += "; mais frequente em " + top
		}
		return []Finding{{Source: a.src.Name, Rule: RuleErrors, At: now, Message: msg}}
	case a.errActive && pct < a.src.ErrorRatePct/2:
		a.errActive = false
		return []Finding{{Source: a.src.Name, Rule: RuleErrors, Resolved: true, At: now,
			Message: fmt.Sprintf("erros do servidor normalizados (%.0f%% em %s)", pct, fmtDur(a.src.Window.Duration))}}
	}
	return nil
}

func (a *Analyzer) windowTotals(now time.Time) (total, serverErr int) {
	cut := now.Add(-a.src.Window.Duration)
	for i := len(a.minutes) - 1; i >= 0 && a.minutes[i].Start.Add(time.Minute).After(cut); i-- {
		total += a.minutes[i].Total
		serverErr += a.minutes[i].ServerErr
	}
	return
}

// ---------- estatísticas para o painel ----------

// IPStat resume os problemas de um IP nos últimos 30 minutos.
type IPStat struct {
	IP           string    `json:"ip"`
	FailedLogins int       `json:"failed_logins"`
	Denied       int       `json:"denied"`
	ServerErr    int       `json:"server_err"`
	LastPath     string    `json:"last_path"`
	LastSeen     time.Time `json:"last_seen"`
}

// Stats é o resumo de uma fonte de log.
type Stats struct {
	Source       string    `json:"source"`
	Path         string    `json:"path"`
	Status       string    `json:"status,omitempty"` // erro de leitura do arquivo, se houver
	Lines        int       `json:"lines"`
	Invalid      int       `json:"invalid"`
	LastEntry    time.Time `json:"last_entry"`
	Window       string    `json:"window"`
	Requests     int       `json:"requests"`      // na janela das regras
	ServerErrors int       `json:"server_errors"` // na janela
	ClientErrors int       `json:"client_errors"` // na janela
	FailedLogins int       `json:"failed_logins"` // na janela
	Denied       int       `json:"denied"`        // na janela
	PerMinute    []minute  `json:"per_minute"`    // últimos 30 min
	TopIPs       []IPStat  `json:"top_ips"`       // últimos 30 min
	Recent       []Entry   `json:"recent"`        // últimas com problema, mais novas primeiro
	ErrorsActive bool      `json:"errors_active"`
}

// Snapshot monta as estatísticas no instante now.
func (a *Analyzer) Snapshot(now time.Time) Stats {
	a.prune(now)
	st := Stats{
		Source: a.src.Name, Path: a.src.Path, Lines: a.lines, Invalid: a.invalid, LastEntry: a.lastEntry,
		Window: fmtDur(a.src.Window.Duration), ErrorsActive: a.errActive,
		PerMinute: []minute{}, TopIPs: []IPStat{}, Recent: []Entry{},
	}
	cut := now.Add(-a.src.Window.Duration)
	for i := len(a.minutes) - 1; i >= 0 && a.minutes[i].Start.Add(time.Minute).After(cut); i-- {
		st.Requests += a.minutes[i].Total
		st.ServerErrors += a.minutes[i].ServerErr
		st.ClientErrors += a.minutes[i].ClientErr
	}
	a.inWindow(now, func(ev event) {
		switch ev.kind {
		case "login":
			st.FailedLogins++
		case "negado":
			st.Denied++
		}
	})

	// Série de 30 minutos, com zeros nos minutos sem requisições.
	first := now.Truncate(time.Minute).Add(-29 * time.Minute)
	byStart := map[time.Time]minute{}
	for _, m := range a.minutes {
		byStart[m.Start] = m
	}
	for i := 0; i < 30; i++ {
		start := first.Add(time.Duration(i) * time.Minute)
		m := byStart[start]
		m.Start = start
		st.PerMinute = append(st.PerMinute, m)
	}

	ips := map[string]*IPStat{}
	for _, ev := range a.events {
		s := ips[ev.ip]
		if s == nil {
			s = &IPStat{IP: ev.ip}
			ips[ev.ip] = s
		}
		switch ev.kind {
		case "login":
			s.FailedLogins++
		case "negado":
			s.Denied++
		case "erro":
			s.ServerErr++
		}
		s.LastPath, s.LastSeen = ev.path, ev.t
	}
	for _, s := range ips {
		st.TopIPs = append(st.TopIPs, *s)
	}
	sort.Slice(st.TopIPs, func(i, j int) bool {
		ti := st.TopIPs[i].FailedLogins + st.TopIPs[i].Denied + st.TopIPs[i].ServerErr
		tj := st.TopIPs[j].FailedLogins + st.TopIPs[j].Denied + st.TopIPs[j].ServerErr
		return ti > tj || ti == tj && st.TopIPs[i].LastSeen.After(st.TopIPs[j].LastSeen)
	})
	if len(st.TopIPs) > 5 {
		st.TopIPs = st.TopIPs[:5]
	}
	for i := len(a.recent) - 1; i >= 0 && len(st.Recent) < 10; i-- {
		st.Recent = append(st.Recent, a.recent[i])
	}
	return st
}

func fmtDur(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return d.String()
}

func joinSet(set map[string]bool, limit int) string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	extra := ""
	if len(keys) > limit {
		extra = fmt.Sprintf(" e mais %d", len(keys)-limit)
		keys = keys[:limit]
	}
	if len(keys) == 0 {
		return "—"
	}
	return strings.Join(keys, ", ") + extra
}

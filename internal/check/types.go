// Package check define os tipos básicos do monitor (serviço, status,
// resultado) e os verificadores HTTP e TCP.
package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Status representa o estado de um serviço após uma verificação.
// É um tipo enumerado construído com iota.
type Status int

const (
	StatusUnknown  Status = iota // ainda não verificado
	StatusUp                     // respondeu corretamente
	StatusDegraded               // respondeu corretamente, mas acima do limite de latência
	StatusDown                   // não respondeu ou respondeu com erro
)

var statusNames = [...]string{"desconhecido", "online", "lento", "offline"}

// String implementa fmt.Stringer.
func (s Status) String() string {
	if s < 0 || int(s) >= len(statusNames) {
		return fmt.Sprintf("Status(%d)", int(s))
	}
	return statusNames[s]
}

// MarshalJSON serializa o status pelo nome, e não pelo número.
func (s Status) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// OK informa se o serviço está acessível (online ou lento).
func (s Status) OK() bool { return s == StatusUp || s == StatusDegraded }

// Kind é o tipo de verificação.
type Kind string

const (
	KindHTTP Kind = "http"
	KindTCP  Kind = "tcp"
)

// Duration envolve time.Duration para aceitar "30s", "1m" ou um número
// de segundos no JSON de configuração.
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case float64:
		d.Duration = time.Duration(x * float64(time.Second))
	case string:
		p, err := time.ParseDuration(x)
		if err != nil {
			return fmt.Errorf("duração inválida %q: %w", x, err)
		}
		d.Duration = p
	default:
		return fmt.Errorf("duração inválida: %s", b)
	}
	return nil
}

// Service descreve um site, API ou porta TCP a ser monitorado.
type Service struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Kind           Kind     `json:"kind"`
	Target         string   `json:"target"`                    // URL (http) ou host:porta (tcp)
	Interval       Duration `json:"interval"`                  // intervalo entre verificações
	Timeout        Duration `json:"timeout"`                   // tempo máximo de espera
	ExpectedStatus int      `json:"expected_status,omitempty"` // 0 = qualquer 2xx/3xx
	Contains       string   `json:"contains,omitempty"`        // texto que deve aparecer no corpo
	SlowThreshold  Duration `json:"slow_threshold,omitempty"`  // acima disso: "lento"
}

// Valores padrão aplicados por Normalize.
const (
	DefaultInterval      = 30 * time.Second
	DefaultTimeout       = 5 * time.Second
	DefaultSlowThreshold = 2 * time.Second
	MinInterval          = 2 * time.Second
)

var (
	nonSlug   = regexp.MustCompile(`[^a-z0-9]+`)
	unaccents = strings.NewReplacer(
		"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a", "é", "e", "ê", "e", "è", "e",
		"í", "i", "ì", "i", "ó", "o", "ô", "o", "õ", "o", "ò", "o", "ú", "u", "ü", "u", "ç", "c",
	)
)

// Slug gera um identificador simples a partir de um texto
// ("Serviço de Autenticação" -> "servico-de-autenticacao").
func Slug(s string) string {
	s = unaccents.Replace(strings.ToLower(s))
	return strings.Trim(nonSlug.ReplaceAllString(s, "-"), "-")
}

// Normalize valida o serviço e preenche valores padrão.
// Recebe um ponteiro porque altera o próprio valor.
func (s *Service) Normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	s.Target = strings.TrimSpace(s.Target)
	if s.Target == "" {
		return errors.New("alvo (target) é obrigatório")
	}
	if s.Kind == "" {
		s.Kind = KindHTTP
		if !strings.Contains(s.Target, "://") {
			if _, _, err := net.SplitHostPort(s.Target); err == nil {
				s.Kind = KindTCP
			}
		}
	}
	switch s.Kind {
	case KindHTTP:
		u, err := url.Parse(s.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("URL inválida: %q", s.Target)
		}
	case KindTCP:
		if _, _, err := net.SplitHostPort(s.Target); err != nil {
			return fmt.Errorf("endereço TCP inválido %q (use host:porta)", s.Target)
		}
	default:
		return fmt.Errorf("tipo de verificação desconhecido: %q", s.Kind)
	}
	if s.Name == "" {
		s.Name = s.Target
	}
	if s.ID == "" {
		s.ID = Slug(s.Name)
	}
	if s.ID == "" {
		return errors.New("não foi possível gerar um id para o serviço")
	}
	if s.Interval.Duration == 0 {
		s.Interval.Duration = DefaultInterval
	}
	if s.Interval.Duration < MinInterval {
		return fmt.Errorf("intervalo mínimo é %s", MinInterval)
	}
	if s.Timeout.Duration == 0 {
		s.Timeout.Duration = DefaultTimeout
	}
	if s.SlowThreshold.Duration == 0 {
		s.SlowThreshold.Duration = DefaultSlowThreshold
	}
	if s.ExpectedStatus != 0 && (s.ExpectedStatus < 100 || s.ExpectedStatus > 599) {
		return fmt.Errorf("expected_status inválido: %d", s.ExpectedStatus)
	}
	return nil
}

// Result é o resultado de uma única verificação.
type Result struct {
	ServiceID  string        `json:"service_id"`
	Status     Status        `json:"status"`
	Latency    time.Duration `json:"-"`
	LatencyMS  float64       `json:"latency_ms"`
	StatusCode int           `json:"status_code,omitempty"`
	Error      string        `json:"error,omitempty"`
	CheckedAt  time.Time     `json:"checked_at"`
}

// Package analytics busca o número de acessos do site no GoatCounter.
//
// O monitor visita o site "de fora" e não enxerga os visitantes; quem
// conta as visitas é o script count.js do GoatCounter, instalado na
// página. Aqui só consultamos a API dele (https://www.goatcounter.com/api).
package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Snapshot é o resumo de acessos exibido no painel.
type Snapshot struct {
	Enabled   bool      `json:"enabled"`
	Dashboard string    `json:"dashboard,omitempty"` // link para o painel do GoatCounter
	Today     int       `json:"today"`
	Week      int       `json:"week"`  // últimos 7 dias
	Month     int       `json:"month"` // últimos 30 dias
	Daily     []Day     `json:"daily"` // últimos 7 dias, um por dia
	TopPages  []Page    `json:"top_pages"`
	Devices   []Stat    `json:"devices"`  // tipo de tela: celular, tablet, computador
	Systems   []Stat    `json:"systems"`  // sistema operacional
	Browsers  []Stat    `json:"browsers"` // navegador
	UpdatedAt time.Time `json:"updated_at"`
	Error     string    `json:"error,omitempty"`
}

// Day é a contagem de um dia.
type Day struct {
	Day   string `json:"day"` // AAAA-MM-DD
	Count int    `json:"count"`
}

// Page é a contagem de uma página.
type Page struct {
	Path  string `json:"path"`
	Title string `json:"title,omitempty"`
	Count int    `json:"count"`
}

// Stat é a contagem de visitantes de uma categoria (ex.: "Android").
type Stat struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// deviceNames traduz as faixas de tamanho de tela do GoatCounter.
var deviceNames = map[string]string{
	"Phones":                           "Celular",
	"Large phones, small tablets":      "Celular grande / tablet pequeno",
	"Tablets and small laptops":        "Tablet / notebook pequeno",
	"Computer monitors":                "Computador",
	"Computer monitors larger than HD": "Monitor grande",
	"(unknown)":                        "Desconhecido",
}

// Client consulta a API de um site do GoatCounter.
type Client struct {
	BaseURL string // https://CODIGO.goatcounter.com
	Token   string
	HTTP    *http.Client
	Now     func() time.Time // substituível nos testes
}

// New cria um cliente para o código do site (o "CODIGO" de CODIGO.goatcounter.com).
func New(code, token string) *Client {
	return &Client{
		BaseURL: "https://" + code + ".goatcounter.com",
		Token:   token,
		HTTP:    &http.Client{Timeout: 15 * time.Second},
		Now:     time.Now,
	}
}

// Estruturas mínimas das respostas da API (só os campos usados).
type totalResponse struct {
	Total int `json:"total"`
	Stats []struct {
		Day   string `json:"day"`
		Daily int    `json:"daily"`
	} `json:"stats"`
}

type statsResponse struct {
	Stats []struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	} `json:"stats"`
}

func (r statsResponse) list(rename map[string]string) []Stat {
	out := []Stat{}
	for _, st := range r.Stats {
		name := st.Name
		if t, ok := rename[name]; ok {
			name = t
		}
		if name == "" {
			name = "Desconhecido"
		}
		out = append(out, Stat{Name: name, Count: st.Count})
	}
	return out
}

type hitsResponse struct {
	Hits []struct {
		Path  string `json:"path"`
		Title string `json:"title"`
		Count int    `json:"count"`
	} `json:"hits"`
}

// get faz uma requisição autenticada e decodifica o JSON em out.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("GoatCounter recusou o token (HTTP %d: %s); confira GOATCOUNTER_TOKEN e as permissões da chave",
			resp.StatusCode, apiMessage(body))
	case resp.StatusCode == http.StatusTooManyRequests:
		return errors.New("limite de requisições do GoatCounter atingido; tentando de novo no próximo ciclo")
	case resp.StatusCode >= 300:
		return fmt.Errorf("GoatCounter respondeu HTTP %d: %.200s", resp.StatusCode, body)
	}
	return json.Unmarshal(body, out)
}

// apiMessage extrai a explicação que o GoatCounter manda nos erros
// ({"error": "..."} ou {"errors": {...}}); se não houver, usa o corpo cru.
func apiMessage(body []byte) string {
	var e struct {
		Error  string         `json:"error"`
		Errors map[string]any `json:"errors"`
	}
	if json.Unmarshal(body, &e) == nil {
		if e.Error != "" {
			return e.Error
		}
		if len(e.Errors) > 0 {
			return fmt.Sprint(e.Errors)
		}
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		return "sem detalhes"
	}
	return msg
}

func rangeQuery(start, end time.Time) url.Values {
	return url.Values{
		"start": {start.UTC().Format(time.RFC3339)},
		"end":   {end.UTC().Format(time.RFC3339)},
	}
}

// RequestGap é o intervalo mínimo entre o início de duas consultas: a API
// do GoatCounter aceita 4 requisições por segundo.
var RequestGap = 300 * time.Millisecond

// Fetch busca hoje, 7 dias (com a série diária), 30 dias, as páginas mais
// vistas e os dispositivos, sistemas e navegadores dos últimos 30 dias.
// As consultas são independentes e rodam em goroutines paralelas, mas
// cada uma espera um "tique" de um time.Ticker antes de começar, o que
// limita a taxa de requisições (rate limiting).
func (c *Client) Fetch(ctx context.Context) (Snapshot, error) {
	now := c.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())

	var today, week, month totalResponse
	var hits hitsResponse
	var sizes, systems, browsers statsResponse
	last30 := func(limit int) url.Values {
		q := rangeQuery(now.AddDate(0, 0, -30), now)
		q.Set("limit", strconv.Itoa(limit))
		return q
	}
	topQuery := last30(5)

	calls := []func() error{
		func() error { return c.get(ctx, "/api/v0/stats/total", rangeQuery(midnight, now), &today) },
		func() error {
			return c.get(ctx, "/api/v0/stats/total", rangeQuery(midnight.AddDate(0, 0, -6), now), &week)
		},
		func() error {
			return c.get(ctx, "/api/v0/stats/total", rangeQuery(now.AddDate(0, 0, -30), now), &month)
		},
		func() error { return c.get(ctx, "/api/v0/stats/hits", topQuery, &hits) },
		func() error { return c.get(ctx, "/api/v0/stats/sizes", last30(6), &sizes) },
		func() error { return c.get(ctx, "/api/v0/stats/systems", last30(5), &systems) },
		func() error { return c.get(ctx, "/api/v0/stats/browsers", last30(5), &browsers) },
	}
	errs := make([]error, len(calls))
	tick := time.NewTicker(RequestGap) // limitador de taxa compartilhado
	defer tick.Stop()
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i > 0 { // a primeira sai na hora; as demais esperam a vez
				select {
				case <-tick.C:
				case <-ctx.Done():
					errs[i] = ctx.Err()
					return
				}
			}
			errs[i] = call()
		}()
	}
	wg.Wait()
	for _, err := range errs { // as consultas costumam falhar pelo mesmo motivo: mostra só o primeiro erro
		if err != nil {
			return Snapshot{}, err
		}
	}

	snap := Snapshot{
		Enabled:   true,
		Dashboard: c.BaseURL,
		Today:     today.Total,
		Week:      week.Total,
		Month:     month.Total,
		Daily:     []Day{},
		TopPages:  []Page{},
		Devices:   sizes.list(deviceNames),
		Systems:   systems.list(nil),
		Browsers:  browsers.list(nil),
		UpdatedAt: now,
	}
	for _, d := range week.Stats {
		snap.Daily = append(snap.Daily, Day{Day: d.Day, Count: d.Daily})
	}
	for _, h := range hits.Hits {
		snap.TopPages = append(snap.TopPages, Page{Path: h.Path, Title: h.Title, Count: h.Count})
	}
	return snap, nil
}

// Poll busca os dados a cada intervalo até ctx ser cancelado, chamando
// publish a cada atualização (com sucesso ou erro). Em caso de erro, o
// último resumo válido é mantido e só o campo Error muda.
func (c *Client) Poll(ctx context.Context, every time.Duration, publish func(Snapshot)) {
	var last Snapshot
	update := func() {
		fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		snap, err := c.Fetch(fctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			last.Enabled, last.Dashboard, last.Error = true, c.BaseURL, err.Error()
			publish(last)
			return
		}
		last = snap
		publish(last)
	}

	update()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			update()
		}
	}
}

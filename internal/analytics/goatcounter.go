// Package analytics busca o número de acessos do site no GoatCounter.
//
// O monitor visita o site "de fora" e não enxerga os visitantes; quem
// conta as visitas é o script count.js do GoatCounter, instalado na
// página. Aqui só consultamos a API dele (https://www.goatcounter.com/api).
//
// Para economizar consultas, o total de hoje é atualizado
// periodicamente (1 consulta por ciclo) e os detalhes de um período
// (hoje, 7 ou 30 dias) só são buscados quando alguém os pede no painel.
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

// Snapshot é o resumo atualizado periodicamente.
type Snapshot struct {
	Enabled   bool      `json:"enabled"`
	Dashboard string    `json:"dashboard,omitempty"` // link para o painel do GoatCounter
	Today     int       `json:"today"`
	UpdatedAt time.Time `json:"updated_at"`
	Error     string    `json:"error,omitempty"`
}

// Details são os dados de um período, buscados sob demanda.
type Details struct {
	Period    string    `json:"period"` // today, 7d, 30d
	Total     int       `json:"total"`
	Daily     []Day     `json:"daily"`
	TopPages  []Page    `json:"top_pages"`
	Systems   []Stat    `json:"systems"`  // sistema operacional
	Browsers  []Stat    `json:"browsers"` // navegador
	FetchedAt time.Time `json:"fetched_at"`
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

// ErrPeriod indica período desconhecido.
var ErrPeriod = errors.New("período inválido (use today, 7d ou 30d)")

// RequestGap é o intervalo mínimo entre duas consultas à API; o
// GoatCounter aceita 4 por segundo, então 300 ms deixa folga.
var RequestGap = 300 * time.Millisecond

// CacheTTL é por quanto tempo os detalhes de um período são reaproveitados.
var CacheTTL = 2 * time.Minute

// Client consulta a API de um site do GoatCounter. É seguro para uso
// concorrente: a coleta periódica e os pedidos do painel compartilham
// o mesmo limitador de taxa e o mesmo cache.
type Client struct {
	BaseURL string // https://CODIGO.goatcounter.com
	Token   string
	HTTP    *http.Client
	Now     func() time.Time // substituível nos testes

	mu    sync.Mutex
	next  time.Time // próximo horário livre para uma consulta
	cache map[string]Details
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

// wait reserva o próximo horário livre e dorme até ele. Cada chamada
// empurra o próximo horário em RequestGap, então várias goroutines
// consultando ao mesmo tempo saem espaçadas (limitador de taxa).
func (c *Client) wait(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(RequestGap)
	c.mu.Unlock()

	timer := time.NewTimer(at.Sub(now))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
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

// list descarta itens sem nome ou sem visitas: não dizem nada.
func (r statsResponse) list() []Stat {
	out := []Stat{}
	for _, st := range r.Stats {
		name := strings.TrimSpace(st.Name)
		if name == "" || name == "(unknown)" || st.Count == 0 {
			continue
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

// get faz uma requisição autenticada (respeitando o limitador) e
// decodifica o JSON em out. Se o GoatCounter responder 429, espera o
// tempo indicado e tenta mais uma vez.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	for attempt := 0; ; attempt++ {
		if err := c.wait(ctx); err != nil {
			return err
		}
		status, retryAfter, body, err := c.do(ctx, path, q)
		if err != nil {
			var ue *url.Error // tira a URL longa da mensagem, fica só o motivo
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return fmt.Errorf("não foi possível acessar o GoatCounter: %w", err)
		}
		switch {
		case status == http.StatusTooManyRequests && attempt == 0:
			select { // espera o que a API pediu (no máximo 3 s) e tenta de novo
			case <-time.After(min(retryAfter, 3*time.Second)):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		case status == http.StatusTooManyRequests:
			return errors.New("o GoatCounter recusou por excesso de consultas (limite de 4 por segundo); tente de novo em instantes")
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			return fmt.Errorf("GoatCounter recusou o token (HTTP %d: %s); confira GOATCOUNTER_TOKEN e a permissão \"Read statistics\"",
				status, apiMessage(body))
		case status >= 300:
			return fmt.Errorf("GoatCounter respondeu HTTP %d: %s", status, apiMessage(body))
		}
		return json.Unmarshal(body, out)
	}
}

func (c *Client) do(ctx context.Context, path string, q url.Values) (status int, retryAfter time.Duration, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path+"?"+q.Encode(), nil)
	if err != nil {
		return 0, 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, 0, nil, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	retryAfter = time.Second
	for _, h := range []string{"Retry-After", "X-Rate-Limit-Reset"} {
		if n, convErr := strconv.Atoi(resp.Header.Get(h)); convErr == nil && n > 0 {
			retryAfter = time.Duration(n) * time.Second
			break
		}
	}
	return resp.StatusCode, retryAfter, body, err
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

func rangeQuery(start, end time.Time, limit int) url.Values {
	q := url.Values{
		"start": {start.UTC().Format(time.RFC3339)},
		"end":   {end.UTC().Format(time.RFC3339)},
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return q
}

// periodStart devolve o início do período: meia-noite de hoje, ou
// meia-noite de 6/29 dias atrás (7/30 dias contando hoje).
func periodStart(period string, now time.Time) (time.Time, error) {
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	switch period {
	case "today":
		return midnight, nil
	case "7d":
		return midnight.AddDate(0, 0, -6), nil
	case "30d":
		return midnight.AddDate(0, 0, -29), nil
	}
	return time.Time{}, ErrPeriod
}

// Today busca só o total de hoje: 1 consulta.
func (c *Client) Today(ctx context.Context) (int, error) {
	now := c.Now()
	start, _ := periodStart("today", now)
	var r totalResponse
	err := c.get(ctx, "/api/v0/stats/total", rangeQuery(start, now, 0), &r)
	return r.Total, err
}

// Details busca os dados de um período (4 consultas, espaçadas pelo
// limitador). O resultado fica em cache por CacheTTL.
func (c *Client) Details(ctx context.Context, period string) (Details, error) {
	now := c.Now()
	start, err := periodStart(period, now)
	if err != nil {
		return Details{}, err
	}
	c.mu.Lock()
	if d, ok := c.cache[period]; ok && now.Sub(d.FetchedAt) < CacheTTL {
		c.mu.Unlock()
		return d, nil
	}
	c.mu.Unlock()

	var total totalResponse
	var hits hitsResponse
	var systems, browsers statsResponse
	calls := []func() error{
		func() error { return c.get(ctx, "/api/v0/stats/total", rangeQuery(start, now, 0), &total) },
		func() error { return c.get(ctx, "/api/v0/stats/hits", rangeQuery(start, now, 5), &hits) },
		func() error { return c.get(ctx, "/api/v0/stats/systems", rangeQuery(start, now, 5), &systems) },
		func() error { return c.get(ctx, "/api/v0/stats/browsers", rangeQuery(start, now, 5), &browsers) },
	}
	// Goroutines em paralelo; o limitador em get as espaça no tempo.
	errs := make([]error, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = call()
		}()
	}
	wg.Wait()
	for _, err := range errs { // costumam falhar pelo mesmo motivo: mostra só o primeiro
		if err != nil {
			return Details{}, err
		}
	}

	d := Details{
		Period:    period,
		Total:     total.Total,
		Daily:     []Day{},
		TopPages:  []Page{},
		Systems:   systems.list(),
		Browsers:  browsers.list(),
		FetchedAt: now,
	}
	if period != "today" {
		for _, s := range total.Stats {
			d.Daily = append(d.Daily, Day{Day: s.Day, Count: s.Daily})
		}
	}
	for _, h := range hits.Hits {
		d.TopPages = append(d.TopPages, Page{Path: h.Path, Title: h.Title, Count: h.Count})
	}

	c.mu.Lock()
	if c.cache == nil {
		c.cache = make(map[string]Details)
	}
	c.cache[period] = d
	c.mu.Unlock()
	return d, nil
}

// Poll atualiza o total de hoje a cada intervalo até ctx ser cancelado,
// chamando publish a cada atualização (com sucesso ou erro). Em caso de
// erro, o último valor válido é mantido e só o campo Error muda.
func (c *Client) Poll(ctx context.Context, every time.Duration, publish func(Snapshot)) {
	snap := Snapshot{Enabled: true, Dashboard: c.BaseURL}
	update := func() {
		fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		today, err := c.Today(fctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			snap.Error = err.Error()
		} else {
			snap.Today, snap.UpdatedAt, snap.Error = today, c.Now(), ""
		}
		publish(snap)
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

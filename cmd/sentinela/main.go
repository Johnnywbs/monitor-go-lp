// Sentinela: monitor de disponibilidade de serviços web.
//
// Uso:
//
//	sentinela -config config.json             # painel em http://localhost:8080
//	sentinela -config config.json -once       # verifica tudo uma vez (concorrente)
//	sentinela -config config.json -once -sequential
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/analytics"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/logwatch"
	"github.com/Johnnywbs/monitor-go-lp/internal/monitor"
	"github.com/Johnnywbs/monitor-go-lp/internal/store"
	"github.com/Johnnywbs/monitor-go-lp/internal/web"
)

type config struct {
	Services []check.Service   `json:"services"`
	Logs     []logwatch.Source `json:"logs"`
}

func loadConfig(path string) (config, error) {
	f, err := os.Open(path)
	if err != nil {
		return config{}, err
	}
	defer f.Close()
	var c config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	var (
		cfgPath     = flag.String("config", "config.json", "arquivo JSON com os serviços")
		addr        = flag.String("addr", env("SENTINELA_ADDR", ":8080"), "endereço do painel web")
		threshold   = flag.Int("threshold", 2, "falhas consecutivas antes de alertar")
		maxConc     = flag.Int("max-concurrency", 32, "máximo de verificações simultâneas")
		histSize    = flag.Int("history", 120, "resultados guardados por serviço")
		resultsOut  = flag.String("results", "", "arquivo JSONL para registrar cada verificação")
		once        = flag.Bool("once", false, "verificar todos os serviços uma vez e sair")
		sequential  = flag.Bool("sequential", false, "com -once: verificar um de cada vez (para comparar)")
		verbose     = flag.Bool("v", false, "log detalhado")
		visitsEvery = flag.Duration("analytics-interval", 5*time.Minute, "intervalo de atualização do total de acessos de hoje (GoatCounter)")
	)
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	cfg, err := loadConfig(*cfgPath)
	services := cfg.Services
	if err != nil {
		logger.Error("erro ao ler configuração", "arquivo", *cfgPath, "erro", err)
		os.Exit(1)
	}
	if len(services) == 0 {
		logger.Warn("nenhum serviço na configuração; cadastre pelo painel", "arquivo", *cfgPath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		os.Exit(runOnce(ctx, services, !*sequential))
	}

	st := store.New(*histSize)
	if *resultsOut != "" {
		f, err := os.OpenFile(*resultsOut, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			logger.Error("erro ao abrir arquivo de resultados", "erro", err)
			os.Exit(1)
		}
		defer f.Close()
		st.SetResultLog(f)
	}

	mon := monitor.New(monitor.Options{
		Store:          st,
		Notifier:       buildNotifier(logger),
		Threshold:      *threshold,
		MaxConcurrency: *maxConc,
		Logger:         logger,
	})
	for _, svc := range services {
		if _, err := mon.Add(svc); err != nil {
			logger.Error("serviço ignorado", "servico", svc.Name, "erro", err)
		}
	}
	if err := mon.Start(ctx); err != nil {
		logger.Error("falha ao iniciar", "erro", err)
		os.Exit(1)
	}

	// Leitura de logs: uma goroutine Watch por arquivo (que por sua vez
	// usa outra goroutine para acompanhar o arquivo).
	var logsWG sync.WaitGroup
	for _, src := range cfg.Logs {
		if err := src.Normalize(); err != nil {
			logger.Error("log ignorado", "erro", err)
			continue
		}
		logger.Info("lendo log de acesso", "nome", src.Name, "arquivo", src.Path)
		logsWG.Add(1)
		go func() {
			defer logsWG.Done()
			logwatch.Watch(ctx, src, 2*time.Second, func(f logwatch.Finding) {
				mon.Raise(findingToAlert(f))
			}, st.SetLogStats)
		}()
	}

	// Acessos ao site via GoatCounter (opcional): uma goroutine atualiza
	// o total de hoje periodicamente; os detalhes são buscados sob demanda.
	var visits web.VisitsSource
	if code, token := os.Getenv("GOATCOUNTER_CODE"), os.Getenv("GOATCOUNTER_TOKEN"); code != "" && token != "" {
		gc := analytics.New(code, token)
		if u := os.Getenv("GOATCOUNTER_URL"); u != "" { // GoatCounter hospedado por conta própria
			gc.BaseURL = strings.TrimRight(u, "/")
		}
		logger.Info("acessos via GoatCounter ativados", "site", gc.BaseURL, "intervalo", *visitsEvery)
		visits = gc
		go gc.Poll(ctx, *visitsEvery, func(snap analytics.Snapshot) {
			if snap.Error != "" {
				logger.Warn("falha ao consultar acessos", "erro", snap.Error)
			} else {
				logger.Info("acessos atualizados", "hoje", snap.Today)
			}
			st.SetAnalytics(snap)
		})
	} else if code != "" || token != "" {
		logger.Warn("para ver acessos, defina GOATCOUNTER_CODE e GOATCOUNTER_TOKEN")
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           web.New(st, mon, os.Getenv("SENTINELA_TOKEN"), logger).WithVisits(visits).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logger.Info("painel disponível; abra no navegador (Ctrl+C para sair)", "url", "http://localhost"+*addr, "servicos", len(services))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("servidor web", "erro", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("encerrando…")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	mon.Wait()
	logsWG.Wait()
}

// findingToAlert converte um achado da leitura de logs em alerta.
func findingToAlert(f logwatch.Finding) alert.Alert {
	kind := alert.KindSecurity
	switch {
	case f.Rule == logwatch.RuleErrors && f.Resolved:
		kind = alert.KindRecovered
	case f.Rule == logwatch.RuleErrors:
		kind = alert.KindErrors
	}
	return alert.Alert{
		ServiceID:   "log-" + check.Slug(f.Source),
		ServiceName: f.Source,
		Target:      "log de acesso",
		Kind:        kind,
		Message:     f.Message,
		At:          f.At,
		Detail:      f.IP,
	}
}

// buildNotifier monta os canais de alerta a partir de variáveis de ambiente.
func buildNotifier(logger *slog.Logger) alert.Notifier {
	n := alert.Multi{alert.LogNotifier{Logger: logger}}
	if url := os.Getenv("SENTINELA_WEBHOOK"); url != "" {
		n = append(n, alert.WebhookNotifier{URL: url})
		logger.Info("alertas por webhook ativados")
	}
	if addr := os.Getenv("SMTP_ADDR"); addr != "" {
		to := strings.Split(os.Getenv("ALERT_EMAIL_TO"), ",")
		n = append(n, alert.EmailNotifier{
			Addr:     addr,
			Username: os.Getenv("SMTP_USER"),
			Password: os.Getenv("SMTP_PASS"),
			From:     env("SMTP_FROM", os.Getenv("SMTP_USER")),
			To:       to,
		})
		logger.Info("alertas por e-mail ativados", "para", to)
	}
	return n
}

func runOnce(ctx context.Context, services []check.Service, concurrent bool) int {
	valid := services[:0]
	for _, s := range services {
		if err := s.Normalize(); err != nil {
			fmt.Fprintf(os.Stderr, "ignorando %q: %v\n", s.Name, err)
			continue
		}
		valid = append(valid, s)
	}
	start := time.Now()
	results := monitor.CheckAll(ctx, check.Defaults(), valid, concurrent)
	elapsed := time.Since(start)

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVIÇO\tSTATUS\tTOTAL\tDNS\tCONEXÃO\tSERVIDOR\tCERT\tDETALHE")
	down := 0
	for i, r := range results {
		if !r.Status.OK() {
			down++
		}
		dns, conn, server, cert := "-", "-", "-", "-"
		if t := r.Timing; t != nil {
			dns, conn = fmt.Sprintf("%.0f", t.DNSMS), fmt.Sprintf("%.0f", t.ConnectMS)
			if t.ServerMS > 0 {
				server = fmt.Sprintf("%.0f", t.ServerMS)
			}
		}
		if r.TLS != nil {
			cert = fmt.Sprintf("%dd", r.TLS.DaysLeft)
		}
		detail := r.Error
		if detail == "" && r.HTTP != nil {
			detail = fmt.Sprintf("%d %s %s", r.StatusCode, r.HTTP.Proto, humanBytes(r.HTTP.Bytes))
		} else if detail == "" {
			detail = r.RemoteIP
		}
		fmt.Fprintf(tw, "%s\t%s\t%.0f ms\t%s\t%s\t%s\t%s\t%s\n",
			valid[i].Name, r.Status, r.LatencyMS, dns, conn, server, cert, detail)
	}
	tw.Flush()
	mode := "concorrente (goroutines)"
	if !concurrent {
		mode = "sequencial"
	}
	fmt.Printf("\n%d serviço(s) em %s — modo %s\n", len(results), elapsed.Round(time.Millisecond), mode)
	if down > 0 {
		return 1
	}
	return 0
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

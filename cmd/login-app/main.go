// login-app é o sistema de login de demonstração. Grava o log de acesso
// (formato nginx/Apache) no arquivo indicado e também no terminal.
//
//	go run ./cmd/login-app -addr :8081 -log logs/access.log
//	docker compose up --build        # mesma coisa, dentro de um contêiner
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "time/tzdata" // a imagem scratch não tem fusos horários

	"github.com/Johnnywbs/monitor-go-lp/internal/loginapp"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("ADDR", ":8080"), "endereço")
	logPath := flag.String("log", env("LOG_FILE", "logs/access.log"), "arquivo do log de acesso")
	health := flag.Bool("healthcheck", false, "verifica /health e sai (usado pelo HEALTHCHECK do Docker)")
	flag.Parse()

	if *health { // a imagem é "scratch": não tem wget nem curl
		port := (*addr)[strings.LastIndex(*addr, ":"):]
		c := &http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get("http://127.0.0.1" + port + "/health")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}

	users := loginapp.ParseUsers(env("LOGIN_USERS", "aluno:aluno123,admin:admin123"))
	admins := map[string]bool{}
	for _, a := range strings.Split(env("LOGIN_ADMINS", "admin"), ",") {
		admins[strings.TrimSpace(a)] = true
	}
	failure, _ := strconv.ParseFloat(env("RELATORIO_FALHA", "0.3"), 64)

	if err := os.MkdirAll(filepath.Dir(*logPath), 0o755); err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatalf("não foi possível abrir o log %s: %v", *logPath, err)
	}
	defer f.Close()

	app := loginapp.New(loginapp.Config{
		Users:       users,
		Admins:      admins,
		TrustProxy:  env("TRUST_PROXY", "") == "1",
		FailureRate: failure,
	}, loginapp.NewAccessLog(io.MultiWriter(f, os.Stdout)))

	srv := &http.Server{Addr: *addr, Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		log.Printf("sistema de login em %s · log em %s · %d usuários", *addr, *logPath, len(users))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
}

// Package web expõe o painel e a API HTTP do monitor usando apenas a
// biblioteca padrão (net/http com os padrões de rota do Go 1.22+).
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/analytics"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
	"github.com/Johnnywbs/monitor-go-lp/internal/store"
)

//go:embed static
var staticFiles embed.FS

// Controller é o que o servidor precisa do monitor para alterar serviços.
type Controller interface {
	Add(check.Service) (check.Service, error)
	Remove(id string) error
	Trigger(id string) error
}

// VisitsSource busca detalhes de acessos sob demanda (GoatCounter).
type VisitsSource interface {
	Details(ctx context.Context, period string) (analytics.Details, error)
}

// Server agrupa as dependências dos handlers.
type Server struct {
	store  *store.Store
	ctrl   Controller
	visits VisitsSource // nil se o GoatCounter não estiver configurado
	token  string       // se vazio, a API de escrita fica aberta (uso local)
	log    *slog.Logger
}

// New cria o servidor.
func New(st *store.Store, ctrl Controller, token string, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{store: st, ctrl: ctrl, token: token, log: logger}
}

// WithVisits liga a consulta de detalhes de acessos.
func (s *Server) WithVisits(v VisitsSource) *Server {
	s.visits = v
	return s
}

// Handler monta as rotas.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFiles, "static")

	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/services", s.listServices)
	mux.HandleFunc("GET /api/services/{id}", s.getService)
	mux.HandleFunc("POST /api/services", s.auth(s.addService))
	mux.HandleFunc("DELETE /api/services/{id}", s.auth(s.removeService))
	mux.HandleFunc("POST /api/services/{id}/check", s.auth(s.triggerCheck))
	mux.HandleFunc("GET /api/alerts", s.listAlerts)
	mux.HandleFunc("GET /api/logs", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.store.LogStats())
	})
	mux.HandleFunc("GET /api/analytics", s.getAnalytics)
	mux.HandleFunc("GET /api/analytics/{period}", s.getVisitDetails)
	mux.HandleFunc("GET /api/events", s.events)

	return s.logRequests(mux)
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	withHistory := r.URL.Query().Get("history") == "1"
	writeJSON(w, http.StatusOK, s.store.Summaries(withHistory))
}

func (s *Server) getService(w http.ResponseWriter, r *http.Request) {
	sum, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) addService(w http.ResponseWriter, r *http.Request) {
	var svc check.Service
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&svc); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("JSON inválido: %w", err))
		return
	}
	svc, err := s.ctrl.Add(svc)
	switch {
	case errors.Is(err, store.ErrExists):
		writeError(w, http.StatusConflict, err)
	case err != nil:
		writeError(w, http.StatusBadRequest, err)
	default:
		writeJSON(w, http.StatusCreated, svc)
	}
}

func (s *Server) removeService(w http.ResponseWriter, r *http.Request) {
	if err := s.ctrl.Remove(r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) triggerCheck(w http.ResponseWriter, r *http.Request) {
	if err := s.ctrl.Trigger(r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "agendado"})
}

func (s *Server) getAnalytics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Analytics())
}

// getVisitDetails só consulta o GoatCounter quando o painel pede um
// período (hoje, 7d, 30d); o cliente guarda o resultado por 2 minutos.
func (s *Server) getVisitDetails(w http.ResponseWriter, r *http.Request) {
	if s.visits == nil {
		writeError(w, http.StatusNotFound, errors.New("GoatCounter não configurado"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	d, err := s.visits.Details(ctx, r.PathValue("period"))
	switch {
	case errors.Is(err, analytics.ErrPeriod):
		writeError(w, http.StatusBadRequest, err)
	case err != nil:
		writeError(w, http.StatusBadGateway, err)
	default:
		writeJSON(w, http.StatusOK, d)
	}
}

func (s *Server) listAlerts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Alerts())
}

// events implementa Server-Sent Events: o navegador mantém a conexão
// aberta e recebe cada resultado e alerta assim que acontecem.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming não suportado", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	events, unsubscribe := s.store.Subscribe()
	defer unsubscribe()

	fmt.Fprint(w, ": conectado\n\n")
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-events:
			if !ok {
				return
			}
			data, err := json.Marshal(ev.Data)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		}
	}
}

// auth é um middleware (função que recebe e devolve um handler).
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				writeError(w, http.StatusUnauthorized, errors.New("token inválido ou ausente"))
				return
			}
		}
		next(w, r)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush repassa o Flush para o writer original (necessário para SSE).
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path != "/api/events" {
			s.log.Debug("http", "metodo", r.Method, "caminho", r.URL.Path, "status", rec.status, "dur", time.Since(start))
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// demo-api é uma API de testes para a apresentação: permite derrubar,
// deixar lento e recuperar um serviço para mostrar os alertas do
// Sentinela ao vivo.
//
//	go run ./cmd/demo-api            # escuta em :9090
//	curl -X POST localhost:9090/admin/mode?m=down   # passa a responder 503
//	curl -X POST localhost:9090/admin/mode?m=slow   # passa a demorar 3s
//	curl -X POST localhost:9090/admin/mode?m=ok     # volta ao normal
//	curl -X POST localhost:9090/admin/bump          # muda o conteúdo (alerta "conteúdo alterado")
package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", ":9090", "endereço")
	flag.Parse()

	var mode atomic.Value // guarda "ok", "slow", "down" ou "flaky"
	mode.Store("ok")
	var version atomic.Int64 // muda o corpo da resposta a cada /admin/bump
	version.Store(1)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load().(string) {
		case "down":
			http.Error(w, `{"status":"erro"}`, http.StatusServiceUnavailable)
			return
		case "slow":
			time.Sleep(3 * time.Second)
		case "flaky":
			if rand.IntN(2) == 0 {
				http.Error(w, `{"status":"erro"}`, http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","versao":%d}`, version.Load())
	})
	mux.HandleFunc("POST /admin/mode", func(w http.ResponseWriter, r *http.Request) {
		m := r.URL.Query().Get("m")
		switch m {
		case "ok", "slow", "down", "flaky":
			mode.Store(m)
			log.Printf("modo alterado para %q", m)
			fmt.Fprintf(w, "modo: %s\n", m)
		default:
			http.Error(w, "use m=ok|slow|down|flaky", http.StatusBadRequest)
		}
	})

	mux.HandleFunc("POST /admin/bump", func(w http.ResponseWriter, _ *http.Request) {
		v := version.Add(1)
		log.Printf("conteúdo alterado para a versão %d", v)
		fmt.Fprintf(w, "versão: %d\n", v)
	})

	log.Printf("demo-api em %s (modo ok)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

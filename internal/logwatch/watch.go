package logwatch

import (
	"context"
	"time"
)

// Watch acompanha uma fonte de log até ctx ser cancelado:
//
//   - uma goroutine (Tail) lê o arquivo e manda as linhas por um channel;
//   - esta goroutine interpreta cada linha, aplica as regras (Analyzer) e
//     chama onFinding para cada achado;
//   - a cada statsEvery, publica as estatísticas com onStats.
//
// O Analyzer só é usado aqui, então não precisa de mutex.
func Watch(ctx context.Context, src Source, statsEvery time.Duration,
	onFinding func(Finding), onStats func(Stats)) {

	lines := make(chan string, 256)
	status := make(chan string, 1)
	go Tail(ctx, src.Path, src.FromStart, 300*time.Millisecond, lines, func(s string) {
		select { // guarda só o estado mais recente
		case status <- s:
		default:
			select {
			case <-status:
			default:
			}
			status <- s
		}
	})

	an := NewAnalyzer(src)
	ticker := time.NewTicker(statsEvery)
	defer ticker.Stop()
	readStatus, dirty := "", true
	lastPublish := time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case s := <-status:
			readStatus, dirty = s, true
		case line := <-lines:
			e, err := Parse(line)
			if err != nil {
				an.Invalid()
			} else {
				for _, f := range an.Observe(e) {
					onFinding(f)
				}
			}
			dirty = true
		case <-ticker.C:
			// Publica quando algo mudou e, mesmo sem linhas novas, a cada
			// 30 s, para as janelas de tempo "andarem" no painel.
			if dirty || time.Since(lastPublish) >= 30*time.Second {
				st := an.Snapshot(time.Now())
				st.Status = readStatus
				onStats(st)
				dirty, lastPublish = false, time.Now()
			}
		}
	}
}

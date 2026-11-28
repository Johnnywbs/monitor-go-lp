package logwatch

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

// Tail acompanha um arquivo como o "tail -F": envia cada linha nova
// pelo channel out até ctx ser cancelado.
//
//   - fromStart=false começa do fim (ignora o que já estava no arquivo);
//   - se o arquivo for zerado (truncado), volta ao início;
//   - se o arquivo for trocado (rotação de log), reabre o novo;
//   - se o arquivo ainda não existir, espera ele aparecer.
//
// status recebe mensagens de estado ("" = lendo normalmente).
func Tail(ctx context.Context, path string, fromStart bool, poll time.Duration, out chan<- string, status func(string)) {
	var f *os.File
	var reader *bufio.Reader
	var offset int64
	var partial strings.Builder
	first := true

	closeFile := func() {
		if f != nil {
			f.Close()
			f = nil
		}
	}
	defer closeFile()

	sleep := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
			return true
		}
	}

	for {
		if f == nil {
			var err error
			f, err = os.Open(path)
			if err != nil {
				first = false // quando o arquivo aparecer, tudo nele é novo: ler desde o início
				if errors.Is(err, fs.ErrNotExist) {
					status("arquivo ainda não existe: " + path)
				} else {
					status(err.Error())
				}
				if !sleep() {
					return
				}
				continue
			}
			offset = 0
			if first && !fromStart { // na primeira abertura, pula o histórico
				offset, _ = f.Seek(0, io.SeekEnd)
			}
			first = false
			reader = bufio.NewReader(f)
			partial.Reset()
			status("")
		}

		line, err := reader.ReadString('\n')
		offset += int64(len(line))
		if err == nil {
			partial.WriteString(line)
			text := strings.TrimRight(partial.String(), "\r\n")
			partial.Reset()
			if text == "" {
				continue
			}
			select {
			case out <- text:
			case <-ctx.Done():
				return
			}
			continue
		}
		partial.WriteString(line) // linha ainda incompleta: guarda e espera o resto
		if !errors.Is(err, io.EOF) {
			status(err.Error())
			closeFile()
			continue
		}

		// Fim do arquivo: espera mais dados e confere truncamento/rotação.
		if !sleep() {
			return
		}
		cur, errStat := os.Stat(path)
		open, errOpen := f.Stat()
		switch {
		case errStat != nil: // arquivo apagado: reabre quando voltar
			closeFile()
		case errOpen == nil && !os.SameFile(cur, open): // rotação: arquivo novo no lugar, lido desde o início
			closeFile()
		case cur.Size() < offset: // truncado: volta ao início
			f.Seek(0, io.SeekStart)
			reader.Reset(f)
			offset = 0
			partial.Reset()
		}
	}
}

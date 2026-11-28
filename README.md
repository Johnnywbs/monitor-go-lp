# Sentinela

Monitor de disponibilidade de serviços web escrito em Go. Projeto da disciplina **CIC0093 - Linguagens de Programação (UnB)**.

Site do projeto: https://johnnywbs.github.io/monitor-go-lp/

O Sentinela verifica periodicamente sites, APIs (HTTP) e portas (TCP), mede o tempo de resposta, guarda o histórico,
mostra tudo em um painel web ao vivo e emite alertas (painel, log, webhook e e-mail) quando algum serviço cai ou volta.
Usa apenas a biblioteca padrão do Go.

## Executar

Requer Go 1.22 ou mais novo.

```sh
go run ./cmd/sentinela -config config.json          # painel em http://localhost:8080
go run ./cmd/sentinela -config config.json -once    # verifica tudo uma vez (concorrente)
go run ./cmd/sentinela -config config.json -once -sequential
go test -race ./...
```

### Demonstração de alertas

```sh
go run ./cmd/demo-api                                # terminal 1
go run ./cmd/sentinela -config config.demo.json      # terminal 2
curl -X POST "localhost:9090/admin/mode?m=down"      # terminal 3: derruba
curl -X POST "localhost:9090/admin/mode?m=ok"        # recupera
```

Modos da demo-api: `ok`, `slow` (3 s), `down` (503), `flaky` (falha metade das vezes).

### Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-config` | `config.json` | arquivo com os serviços |
| `-addr` | `:8080` | endereço do painel |
| `-threshold` | `2` | falhas seguidas antes de alertar |
| `-max-concurrency` | `32` | verificações simultâneas |
| `-history` | `120` | resultados guardados por serviço |
| `-results` | — | arquivo JSONL para registrar cada verificação |
| `-once` / `-sequential` | — | verificar uma vez e sair / sem goroutines |
| `-v` | — | log detalhado |

### Variáveis de ambiente

| Variável | Uso |
|---|---|
| `SENTINELA_WEBHOOK` | URL de webhook (Discord, Slack, Google Chat…) |
| `SMTP_ADDR`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `ALERT_EMAIL_TO` | alertas por e-mail |
| `SENTINELA_TOKEN` | se definido, exige `Authorization: Bearer <token>` para alterar serviços pela API |

### Configuração de um serviço

```json
{ "name": "Site do projeto", "kind": "http", "target": "https://johnnywbs.github.io/monitor-go-lp/",
  "interval": "30s", "timeout": "5s", "slow_threshold": "2s", "expected_status": 200, "contains": "Sentinela" }
```

`kind` pode ser `http` ou `tcp` (`target` no formato `host:porta`). Se omitido, é inferido pelo alvo.

## API

| Método | Rota | Descrição |
|---|---|---|
| GET | `/api/services[?history=1]` | estado de todos os serviços |
| GET | `/api/services/{id}` | estado e histórico de um serviço |
| POST | `/api/services` | cadastra serviço (JSON acima) |
| DELETE | `/api/services/{id}` | remove serviço |
| POST | `/api/services/{id}/check` | verifica agora |
| GET | `/api/alerts` | alertas recentes |
| GET | `/api/events` | eventos ao vivo (Server-Sent Events) |
| GET | `/healthz` | saúde do próprio monitor |

## Estrutura

```
cmd/sentinela      programa principal (flags, configuração, encerramento limpo)
cmd/demo-api       API de testes para demonstrar quedas e recuperações
internal/check     tipos (Service, Result, Status) e verificadores HTTP/TCP
internal/monitor   goroutine por serviço, semáforo, agregador e notificador
internal/alert     detecção de queda/recuperação e canais de notificação
internal/store     estado, histórico (Ring[T] genérico) e eventos para o painel
internal/web       API HTTP, SSE e painel embutido (embed)
docs/              site do projeto (GitHub Pages)
```

## Docker

```sh
docker build -t sentinela .
docker run -p 8080:8080 sentinela
```

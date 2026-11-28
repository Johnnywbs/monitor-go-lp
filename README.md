# Sentinela

Monitor de disponibilidade de serviços web escrito em Go. Projeto da disciplina **CIC0093 - Linguagens de Programação (UnB)**.

Site do projeto: https://johnnywbs.github.io/monitor-go-lp/

O Sentinela verifica periodicamente sites, APIs (HTTP) e portas (TCP), mede o tempo de resposta dividido em DNS,
conexão (TCP + TLS) e resposta do servidor, acompanha certificado TLS, versão HTTP, tamanho, IP e mudanças de conteúdo,
guarda o histórico e as quedas (início, duração e motivo), mostra tudo em um painel web ao vivo no estilo de página de status e emite alertas (painel, log,
webhook e e-mail) quando um serviço cai ou volta, quando o certificado está perto de vencer ou quando o conteúdo muda.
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
`curl -X POST localhost:9090/admin/bump` muda o conteúdo da resposta (dispara o alerta de conteúdo alterado).

### Monitoração de logs (sistema de login em Docker)

Além de visitar os sites "de fora", o Sentinela lê o **log de acesso** de um sistema e detecta padrões
de ataque e de erro. Para demonstrar, o repositório traz um sistema de login simples que roda em Docker
e grava o log no formato padrão do nginx/Apache em `./logs/access.log`:

```sh
docker compose up --build -d                  # sistema de login em http://localhost:8081
go run ./cmd/sentinela -config config.json    # painel em http://localhost:8080

# em outro terminal: gerar acessos
go run ./cmd/demo-trafego -modo normal        # visitantes comuns
go run ./cmd/demo-trafego -modo ataque-senha  # um IP errando a senha 15 vezes
go run ./cmd/demo-trafego -modo varredura     # um IP tentando /admin, /.env, /wp-login.php…
go run ./cmd/demo-trafego -modo erros         # muitas falhas em /relatorio (erros 5xx)

docker compose down                           # para o sistema de login
```

Usuários de teste: `aluno` / `aluno123` e `admin` / `admin123` (só o admin entra em `/admin`).
Sem Docker: `TRUST_PROXY=1 go run ./cmd/login-app -addr :8081 -log logs/access.log`.
`TRUST_PROXY=1` faz o sistema aceitar o cabeçalho `X-Forwarded-For`, que o gerador usa para simular IPs
diferentes; use apenas na demonstração ou atrás de um proxy confiável.

Regras (por arquivo de log, configuráveis na seção `logs` do `config.json`):

| Regra | Padrão | Alerta |
|---|---|---|
| Ataque de senha | ≥ `failed_logins` (5) logins falhos do mesmo IP na janela | `possível ataque de senha: 5 logins falhos do IP …` |
| Acessos negados | ≥ `denied` (10) respostas 401/403/404 do mesmo IP na janela | `IP … teve 10 acessos negados …, tentando: /admin, …` |
| Erros do servidor | ≥ `error_rate_pct` (10%) de respostas 5xx, com pelo menos `error_min_requests` (20) | dispara e avisa quando normaliza |

A janela é `window` (5 min). Depois de alertar, a mesma regra não repete para o mesmo IP por `cooldown` (10 min).
Caminhos em `ignore_paths` (padrão `/health`) não entram na conta. O leitor acompanha o arquivo como o
`tail -F` (começa do fim; percebe arquivo zerado ou trocado), então funciona também com logs reais do nginx/Apache.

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
| `GOATCOUNTER_CODE`, `GOATCOUNTER_TOKEN` | mostra os acessos ao site no painel (ver abaixo) |
| `GOATCOUNTER_URL` | opcional: endereço de um GoatCounter hospedado por conta própria |

### Acessos ao site (GoatCounter)

O monitor acessa o site de fora e não enxerga visitantes. As visitas são contadas pelo
[GoatCounter](https://www.goatcounter.com) (gratuito, sem cookies), cujo script está no `docs/index.html`;
o Sentinela atualiza o total de acessos de hoje a cada 5 minutos (`-analytics-interval`, 1 consulta por vez).
Os detalhes de um período (hoje, 7 ou 30 dias: gráfico diário, páginas, sistemas e navegadores) só são buscados
quando você clica no período no painel, e ficam guardados por 2 minutos. Todas as consultas passam por um limitador
(no máximo uma a cada 0,3 s), já que a API aceita 4 por segundo.

1. Crie a conta em goatcounter.com; o código é o `CODIGO` de `CODIGO.goatcounter.com`.
2. Gere uma chave em *[seu usuário] → API* com permissão de leitura de estatísticas.
3. Rode:

```sh
export GOATCOUNTER_CODE=CODIGO
export GOATCOUNTER_TOKEN=a-chave-gerada   # não versionar
go run ./cmd/sentinela -config config.json
```

### Configuração de um serviço

```json
{ "name": "Site do projeto", "kind": "http", "target": "https://johnnywbs.github.io/monitor-go-lp/",
  "interval": "30s", "timeout": "5s", "slow_threshold": "2s", "expected_status": 200, "contains": "Sentinela",
  "watch_content": true, "cert_warn_days": 14 }
```

- `watch_content`: alerta quando o conteúdo da página muda (compara o SHA-256 do corpo).
- `cert_warn_days`: alerta quando faltarem N dias para o certificado TLS vencer (padrão 14).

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
| GET | `/api/logs` | estatísticas da leitura de logs |
| GET | `/api/analytics` | acessos de hoje (GoatCounter) |
| GET | `/api/analytics/{today,7d,30d}` | detalhes do período (consulta sob demanda) |
| GET | `/api/events` | eventos ao vivo (Server-Sent Events) |
| GET | `/healthz` | saúde do próprio monitor |

## Estrutura

```
cmd/sentinela      programa principal (flags, configuração, encerramento limpo)
cmd/demo-api       API de testes para demonstrar quedas e recuperações
cmd/login-app      sistema de login de demonstração (roda no Docker)
cmd/demo-trafego   gera acessos normais, ataques e erros para a demonstração
internal/check     tipos (Service, Result, Status) e verificadores HTTP/TCP
internal/monitor   goroutine por serviço, semáforo, agregador e notificador
internal/alert     detecção de queda/recuperação e canais de notificação
internal/store     estado, histórico (Ring[T] genérico) e eventos para o painel
internal/analytics consulta de acessos na API do GoatCounter
internal/loginapp  sistema de login e log de acesso (formato nginx/Apache)
internal/logwatch  leitura contínua de logs, janelas de tempo e regras de detecção
internal/web       API HTTP, SSE e painel embutido (embed)
docs/              site do projeto (GitHub Pages)
```

## Docker

```sh
docker build -t sentinela .
docker run -p 8080:8080 sentinela
```

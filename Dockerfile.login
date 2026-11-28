# Sistema de login de demonstração (monitorado pelo Sentinela).

# Etapa 1: compila um binário estático
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/login-app ./cmd/login-app
COPY internal/loginapp ./internal/loginapp
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /login-app ./cmd/login-app

# Etapa 2: imagem vazia ("scratch") só com o binário: ~6 MB, sem shell
FROM scratch
COPY --from=build /login-app /login-app
ENV ADDR=:8080 LOG_FILE=/var/log/app/access.log
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/login-app", "-healthcheck"]
ENTRYPOINT ["/login-app"]

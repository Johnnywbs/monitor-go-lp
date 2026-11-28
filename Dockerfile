# Etapa 1: compila um binário estático
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /sentinela ./cmd/sentinela

# Etapa 2: imagem mínima só com o binário e a configuração
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /sentinela /usr/local/bin/sentinela
COPY config.json /etc/sentinela/config.json
EXPOSE 8080
ENTRYPOINT ["sentinela", "-config", "/etc/sentinela/config.json"]

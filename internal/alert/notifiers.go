package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// LogNotifier escreve o alerta no log estruturado.
type LogNotifier struct{ Logger *slog.Logger }

func (l LogNotifier) Notify(_ context.Context, a Alert) error {
	level := slog.LevelWarn
	if a.Kind == KindRecovered {
		level = slog.LevelInfo
	}
	l.Logger.Log(context.Background(), level, "ALERTA "+a.Title(),
		"servico", a.ServiceID, "tipo", a.Kind, "mensagem", a.Message)
	return nil
}

// WebhookNotifier envia um POST JSON. O corpo traz "text" (Slack,
// Google Chat, Mattermost) e "content" (Discord), então funciona com
// os webhooks mais comuns sem configuração extra.
type WebhookNotifier struct {
	URL    string
	Client *http.Client
}

func (w WebhookNotifier) Notify(ctx context.Context, a Alert) error {
	msg := a.Title() + "\n" + a.Message + "\n" + a.Target
	payload, err := json.Marshal(map[string]any{"text": msg, "content": msg, "alert": a})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: status %d", resp.StatusCode)
	}
	return nil
}

// EmailNotifier envia e-mail via SMTP (ex.: smtp.gmail.com:587 com
// senha de app).
type EmailNotifier struct {
	Addr     string // host:porta
	Username string
	Password string
	From     string
	To       []string
}

func (e EmailNotifier) Notify(_ context.Context, a Alert) error {
	host := e.Addr
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	var auth smtp.Auth
	if e.Username != "" {
		auth = smtp.PlainAuth("", e.Username, e.Password, host)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", e.From)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(e.To, ", "))
	fmt.Fprintf(&b, "Subject: [Sentinela] %s\r\n", a.Title())
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n")
	fmt.Fprintf(&b, "%s\r\n\r\nAlvo: %s\r\nHorário: %s\r\n", a.Message, a.Target, a.At.Format(time.RFC1123))
	if err := smtp.SendMail(e.Addr, auth, e.From, e.To, []byte(b.String())); err != nil {
		return fmt.Errorf("email: %w", err)
	}
	return nil
}

package alert

import (
	"testing"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/check"
)

func kinds(as []Alert) []Kind {
	var out []Kind
	for _, a := range as {
		out = append(out, a.Kind)
	}
	return out
}

func TestDetectorAvailability(t *testing.T) {
	d := NewDetector(2)
	svc := check.Service{ID: "a", Name: "A"}
	now := time.Now()
	seq := []struct {
		st   check.Status
		want Kind // "" = nenhum alerta
	}{
		{check.StatusUp, ""},
		{check.StatusDown, ""},                // 1ª falha: ainda não alerta
		{check.StatusUp, ""},                  // falha isolada, sem alerta
		{check.StatusDown, ""},                // 1ª
		{check.StatusDown, KindDown},          // 2ª: alerta
		{check.StatusDown, ""},                // já alertado
		{check.StatusDegraded, KindRecovered}, // lento conta como acessível
		{check.StatusUp, ""},
	}
	for i, step := range seq {
		got := d.Observe(svc, check.Result{ServiceID: "a", Status: step.st, Error: "erro de teste", CheckedAt: now.Add(time.Duration(i) * time.Second)})
		if step.want == "" && len(got) != 0 || step.want != "" && (len(got) != 1 || got[0].Kind != step.want) {
			t.Fatalf("passo %d (%v): alertas %v, quer %q", i, step.st, kinds(got), step.want)
		}
		if step.want == KindDown && (!got[0].Since.Equal(now.Add(3*time.Second)) || got[0].Detail != "erro de teste") {
			t.Fatalf("queda deveria começar na 1ª falha (passo 3) com o motivo: %+v", got[0])
		}
	}
}

func TestDetectorCertAndContent(t *testing.T) {
	d := NewDetector(1)
	svc := check.Service{ID: "s", Name: "S", WatchContent: true, CertWarnDays: 14}
	res := func(days int, hash string) check.Result {
		return check.Result{ServiceID: "s", Status: check.StatusUp, CheckedAt: time.Now(),
			TLS:  &check.TLSInfo{DaysLeft: days, NotAfter: time.Now().AddDate(0, 0, days)},
			HTTP: &check.HTTPInfo{ContentHash: hash}}
	}
	if got := d.Observe(svc, res(60, "aaaaaaaaaaaaaaaa")); len(got) != 0 {
		t.Fatalf("primeira verificação não deveria alertar: %v", kinds(got))
	}
	if got := d.Observe(svc, res(60, "aaaaaaaaaaaaaaaa")); len(got) != 0 {
		t.Fatalf("mesmo conteúdo: %v", kinds(got))
	}
	got := d.Observe(svc, res(10, "bbbbbbbbbbbbbbbb"))
	if len(got) != 2 || got[0].Kind != KindCert || got[1].Kind != KindChanged {
		t.Fatalf("esperava cert + changed, veio %v", kinds(got))
	}
	if got := d.Observe(svc, res(9, "bbbbbbbbbbbbbbbb")); len(got) != 0 {
		t.Fatalf("aviso de certificado não deve repetir: %v", kinds(got))
	}
}

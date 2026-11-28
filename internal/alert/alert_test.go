package alert

import (
	"testing"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/check"
)

func TestDetector(t *testing.T) {
	d := NewDetector(2)
	svc := check.Service{ID: "a", Name: "A"}
	now := time.Now()
	res := func(s check.Status, i int) check.Result {
		return check.Result{ServiceID: "a", Status: s, CheckedAt: now.Add(time.Duration(i) * time.Second)}
	}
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
		a, ok := d.Observe(svc, res(step.st, i))
		if (step.want == "") == ok || (ok && a.Kind != step.want) {
			t.Fatalf("passo %d (%v): alerta=%v kind=%q, quer %q", i, step.st, ok, a.Kind, step.want)
		}
	}
}

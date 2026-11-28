package store

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Johnnywbs/monitor-go-lp/internal/alert"
	"github.com/Johnnywbs/monitor-go-lp/internal/check"
)

func TestRing(t *testing.T) {
	r := NewRing[int](3)
	for i := 1; i <= 5; i++ {
		r.Push(i)
	}
	if got := r.Items(); !reflect.DeepEqual(got, []int{3, 4, 5}) || r.Len() != 3 {
		t.Fatalf("Items = %v", got)
	}
	r2 := NewRing[string](4)
	r2.Push("a")
	if got := r2.Items(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("Items = %v", got)
	}
}

func TestStoreConcurrent(t *testing.T) {
	s := New(10)
	if err := s.Add(check.Service{ID: "x", Name: "X"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(check.Service{ID: "x"}); err != ErrExists {
		t.Fatalf("esperava ErrExists, veio %v", err)
	}
	events, cancel := s.Subscribe()
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); s.Record(check.Result{ServiceID: "x", Status: check.StatusUp, LatencyMS: 10}) }()
		go func() { defer wg.Done(); _ = s.Summaries(true) }()
	}
	wg.Wait()

	sum, err := s.Get("x")
	if err != nil || sum.Checks != 50 || len(sum.History) != 10 || sum.UptimePct != 100 || sum.AvgLatencyMS != 10 {
		t.Fatalf("resumo incorreto: %+v %v", sum, err)
	}
	if ev := <-events; ev.Type != "result" {
		t.Fatalf("evento inesperado: %+v", ev)
	}
	if _, ok := s.Record(check.Result{ServiceID: "nao-existe"}); ok {
		t.Fatal("Record deveria ignorar serviço inexistente")
	}
}

func TestEmptyJSONIsArray(t *testing.T) {
	if a := New(5).Alerts(); a == nil {
		t.Fatal("Alerts() deve devolver slice vazio, não nil")
	}
}

func TestOutagesAndStateSince(t *testing.T) {
	s := New(10)
	s.Add(check.Service{ID: "x", Name: "X"})
	t0 := time.Now().Add(-10 * time.Minute)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

	s.Record(check.Result{ServiceID: "x", Status: check.StatusUp, CheckedAt: at(0)})
	s.Record(check.Result{ServiceID: "x", Status: check.StatusDegraded, CheckedAt: at(1)}) // lento continua "no ar"
	if sum, _ := s.Get("x"); !sum.StateSince.Equal(at(0)) {
		t.Fatalf("no ar desde %v, quer %v", sum.StateSince, at(0))
	}
	s.Record(check.Result{ServiceID: "x", Status: check.StatusDown, CheckedAt: at(2)})
	s.AddAlert(alert.Alert{ServiceID: "x", Kind: alert.KindDown, At: at(3), Since: at(2), Detail: "status 503"})
	sum, _ := s.Get("x")
	if !sum.StateSince.Equal(at(2)) || sum.Outages24h != 1 || len(sum.Outages) != 1 || sum.Outages[0].End != nil {
		t.Fatalf("queda em andamento: %+v", sum)
	}
	s.Record(check.Result{ServiceID: "x", Status: check.StatusUp, CheckedAt: at(6)})
	s.AddAlert(alert.Alert{ServiceID: "x", Kind: alert.KindRecovered, At: at(6)})
	sum, _ = s.Get("x")
	o := sum.Outages[0]
	if o.End == nil || o.DurationS != 240 || o.Cause != "status 503" || sum.Downtime24hS != 240 || !sum.StateSince.Equal(at(6)) {
		t.Fatalf("queda encerrada: %+v / %+v", o, sum)
	}
}

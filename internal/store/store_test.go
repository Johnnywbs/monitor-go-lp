package store

import (
	"reflect"
	"sync"
	"testing"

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

func TestPercentile(t *testing.T) {
	v := []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
	for p, want := range map[float64]float64{50: 50, 95: 100, 10: 10, 99: 100} {
		if got := Percentile(v, p); got != want {
			t.Errorf("p%v = %v, quer %v", p, got, want)
		}
	}
	if Percentile(nil, 50) != 0 {
		t.Error("vazio deve ser 0")
	}
}

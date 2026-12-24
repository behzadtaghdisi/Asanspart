package sysinfo

import (
	"reflect"
	"testing"
	"time"
)

func TestCPUUsage(t *testing.T) {
	a, ok := parseCPU("cpu  100 0 100 700 100 0 0 0 50 0")
	if !ok || a.total != 1000 || a.idle != 800 {
		t.Fatalf("%+v %v", a, ok)
	}
	// 1000 ticks later: 200 busy, 300 stolen by the host, 500 idle.
	b, _ := parseCPU("cpu  250 0 150 1200 100 0 0 300 150 0")
	if busy, steal := usage(a, b); busy != 20 || steal != 30 {
		t.Fatalf("busy %v, steal %v", busy, steal)
	}
	if busy, steal := usage(b, b); busy != 0 || steal != 0 {
		t.Fatalf("no time passed: %v %v", busy, steal)
	}
	if _, ok := parseCPU("intr 1 2 3 4 5"); ok {
		t.Fatal("not a cpu line")
	}
}

func TestTopProcesses(t *testing.T) {
	p, ok := parseProc("42 (a (b) c) S 1 42 42 0 -1 4194560 1 0 0 0 70 30 0 0 20 0 1 0 5")
	if !ok || p != (procTime{"a (b) c", 100}) {
		t.Fatalf("%+v %v", p, ok)
	}
	old := map[int]procTime{1: {"init", 5}, 2: {"psiphon", 100}, 3: {"psiphon", 100}, 4: {"asanspart", 10}, 6: {"gone", 9}}
	now := map[int]procTime{1: {"init", 5}, 2: {"psiphon", 300}, 3: {"psiphon", 200}, 4: {"asanspart", 60}, 5: {"new", 900}}
	want := []Process{{"psiphon", 30}, {"asanspart", 5}}
	if got := top(old, now, 1000); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

// Readings close together must not be measured over a few milliseconds.
func TestReadingsCloseTogether(t *testing.T) {
	s := &Sampler{}
	s.at, s.last = time.Now(), Info{CPUPercent: 12}
	if got := s.Read(); got.CPUPercent != 12 {
		t.Fatalf("%v", got.CPUPercent)
	}
}

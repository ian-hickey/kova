package cloud

import (
	"sync"
	"testing"
	"time"

	"github.com/ian-hickey/kova/internal/lockfile"
)

func TestRecordEventDedupes(t *testing.T) {
	t.Setenv("KOVA_HOME", t.TempDir())
	ev := EventRecord{Source: "guard", Kind: lockfile.ChangeTamperBlocked, Severity: lockfile.SevHigh, Key: "guard:tamper", Name: "settings.json"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = RecordEvent(ev) }()
	}
	wg.Wait()
	evs, _ := Events()
	if len(evs) != 1 {
		t.Fatalf("eight identical concurrent records should be one event, got %d", len(evs))
	}
	other := ev
	other.Name = "hooks.json"
	_ = RecordEvent(other)
	if evs, _ = Events(); len(evs) != 2 {
		t.Fatalf("a different target is a different event, got %d", len(evs))
	}
	old := DedupeWindow
	DedupeWindow = 10 * time.Millisecond
	defer func() { DedupeWindow = old }()
	time.Sleep(30 * time.Millisecond)
	_ = RecordEvent(ev)
	if evs, _ = Events(); len(evs) != 3 {
		t.Fatalf("the same event after the window is recorded again, got %d", len(evs))
	}
}

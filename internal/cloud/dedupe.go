package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/ian-hickey/kova/internal/store"
)

// DedupeWindow is how long an identical event is considered the same fact. Hooks can fire twice
// for one action (the kova plugin and `kova hooks install` both registered, a harness that
// invokes a matcher per alias) and two processes that start in the same millisecond both find
// the event log empty of the thing they are about to write.
var DedupeWindow = 10 * time.Second

// firstToRecord claims an event signature with an exclusively created marker file, which is
// atomic across processes. It returns false when another record of the same signature landed
// within DedupeWindow. Any filesystem trouble answers true: losing an event is worse than a
// duplicate.
func firstToRecord(e EventRecord) bool {
	sum := sha256.Sum256([]byte(e.Source + "\x00" + string(e.Kind) + "\x00" + e.Key + "\x00" + e.Name + "\x00" + e.ExpectedHash + "\x00" + e.ActualHash))
	dir := filepath.Join(store.Dir(), "recent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return true
	}
	marker := filepath.Join(dir, hex.EncodeToString(sum[:12]))
	if st, err := os.Stat(marker); err == nil {
		if time.Since(st.ModTime()) < DedupeWindow {
			return false
		}
		_ = os.Remove(marker)
	}
	f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return !os.IsExist(err) // lost the race to a concurrent recorder
	}
	_ = f.Close()
	sweepMarkers(dir)
	return true
}

// sweepMarkers removes markers that can no longer suppress anything.
func sweepMarkers(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) < 64 {
		return
	}
	cutoff := time.Now().Add(-10 * DedupeWindow)
	for _, d := range ents {
		if info, err := d.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, d.Name()))
		}
	}
}

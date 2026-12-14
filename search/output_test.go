package search

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestTUICollectorLimits(t *testing.T) {
	mc := NewMatchCollector()
	mc.used = maxCollectedBytes - decoderSlotBytes - 4
	names := []string{"a"}
	if mc.Add("f", names, "m", "cc", 1) || len(mc.Matches) != 0 {
		t.Fatal("accepted oversized record")
	}
	if !mc.Add("f", names, "m", "c", 1) {
		t.Fatal("rejected exact fit")
	}
	names[0] = "changed"
	if mc.Matches[0].Decoders[0] != "a" || mc.Matches[0].Offset != 1 {
		t.Fatal("collector did not retain an independent record")
	}
	if mc.Add("", []string{""}, "", "", 0) || mc.Add("", nil, "m", "", 0) {
		t.Fatal("byte budget exceeded")
	}
	mc.Matches = make([]Match, maxCollectedMatches)
	if mc.Add("", nil, "", "", 0) {
		t.Fatal("count budget exceeded")
	}
}

func TestCollectorWindowBudget(t *testing.T) {
	mc := NewMatchCollector()
	mc.used = maxCollectedBytes - 7
	if mc.addWindow("f", nil, "x", "123x56", 3, 3, 4, 3) {
		t.Fatal("retained window exceeded budget")
	}
	if !mc.addWindow("f", nil, "x", "12x45", 2, 2, 3, 2) {
		t.Fatal("preview counted twice")
	}
	if m := mc.Matches[0]; m.Context != "x" || m.ExpandedContext() != "12x45" || mc.used != maxCollectedBytes {
		t.Fatalf("unexpected result: %+v", m)
	}
}

func TestContextIndexRepeatedText(t *testing.T) {
	mc := NewMatchCollector()
	if !mc.addWindow("f", nil, "ab", "xxab ab yy", 105, 2, 8, 5) {
		t.Fatal("cannot collect")
	}
	m := mc.Matches[0]
	if m.ContextIndex(true) != 5 || m.ContextIndex(false) != 3 || m.Context != "ab ab " {
		t.Fatalf("wrong hit: %+v", m)
	}
}

func TestTUICollectorConcurrent(t *testing.T) {
	var mc MatchCollector
	var wg sync.WaitGroup
	for i := range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !mc.Add("path", nil, "x", "", i) {
				t.Error("unexpected overflow")
			}
		}()
	}
	wg.Wait()
	if len(mc.Matches) != 500 || mc.used != 2500 {
		t.Fatalf("matches=%d bytes=%d", len(mc.Matches), mc.used)
	}
}

func TestAuditDatabaseErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenDatabase(dir); err == nil {
		t.Fatal("opened directory")
	}
	path := filepath.Join(dir, "db")
	for _, data := range []string{"", "null", "{", `{"records":42}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if db, err := OpenDatabase(path); err == nil || db != nil {
			t.Fatalf("accepted %q", data)
		}
	}
}

func TestAuditDatabaseSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	db, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	id := db.AddScan("a", []string{"f"}, "")
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("database not private")
	}
	db.AddRecord(id, "f", "a", "a", "", nil, 2)
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := OpenDatabase(path)
	if err != nil || len(got.Scans) != 1 || len(got.Records) != 1 || got.Records[0].Offset != 2 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Skip(err)
	}
	if _, err := OpenDatabase(link); err == nil {
		t.Fatal("followed database symlink")
	}
	db.path = link
	if err := db.Save(); err == nil {
		t.Fatal("saved to symlink")
	}
}

func TestAuditWatchAndTerminalText(t *testing.T) {
	if got := TerminalText("é\r\n\x1b\xff\u202e"); got != `é\r\n\x1b\xff\u202e` {
		t.Fatalf("unsafe text: %q", got)
	}
	if err := NewWatchMode(nil, "", &Searcher{}, 0).Run(); err == nil {
		t.Fatal("accepted zero interval")
	}
	if err := NewWatchMode(nil, "", nil, time.Hour).Run(); err == nil {
		t.Fatal("accepted nil searcher")
	}
	w := NewWatchMode(nil, "", &Searcher{}, time.Hour)
	w.Stop()
	w.Stop()
	if err := w.Run(); err != nil {
		t.Fatal(err)
	}
}

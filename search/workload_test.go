package search

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Run a short sample with go test ./search -run '^$' -bench '^BenchmarkWorkload$' -benchtime=200ms.
func BenchmarkWorkload(b *testing.B) {
	const (
		line = "2026-01-01T12:00:00Z INFO service=queue job=1234 status=done\n"
		hit  = "sample-427"
		miss = "sample-428"
	)
	write := func(path, text string) int64 {
		b.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			b.Fatal(err)
		}
		return int64(len(text))
	}
	small := b.TempDir()
	var smallBytes int64
	for i := range 64 {
		text := strings.Repeat(line, 8)
		if i%8 == 0 {
			text += "event=" + hit + "\n"
		}
		smallBytes += write(filepath.Join(small, fmt.Sprintf("%02d.log", i)), text)
	}
	large := filepath.Join(b.TempDir(), "queue.log")
	largeBytes := write(large, strings.Repeat(line, 8192)+"event="+hit+"\n")
	nested := filepath.Join(b.TempDir(), "batch.b64")
	encode := base64.StdEncoding.EncodeToString
	batch := strings.Repeat(line, 16) + "event=" + hit + "\n"
	nestedBytes := write(nested, encode([]byte(encode([]byte(batch)))))

	run := func(name, path string, size int64, pattern string, workers, depth int, strict, wantMatch bool) {
		b.Run(name, func(b *testing.B) {
			s := NewSearcher([]string{path}, pattern, true, true, false, workers, depth, 10, 30, false, false, nil, 0, nil, false)
			s.Strict = strict
			s.out = io.Discard
			s.color = false
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				if err := s.Run(); err != nil {
					b.Fatal(err)
				}
				if got := s.Matched(); got != wantMatch {
					b.Fatalf("Matched() = %t, want %t", got, wantMatch)
				}
			}
		})
	}
	for _, workers := range []int{1, 4} {
		name := fmt.Sprintf("SmallFiles/Depth1/Workers%d/", workers)
		run(name+"Match", small, smallBytes, hit, workers, 1, false, true)
		run(name+"NoMatch", small, smallBytes, miss, workers, 1, false, false)
	}
	run("Large/Depth0/Match", large, largeBytes, hit, 1, 0, false, true)
	run("Large/Depth0/NoMatch", large, largeBytes, miss, 1, 0, false, false)
	for _, mode := range []string{"Normal", "Strict"} {
		// Keep the full decoder set on a small input; only depth 2 reaches the event.
		run("Nested/"+mode+"/Depth1", nested, nestedBytes, hit, 1, 1, mode == "Strict", false)
		run("Nested/"+mode+"/Depth2", nested, nestedBytes, hit, 1, 2, mode == "Strict", true)
	}
}

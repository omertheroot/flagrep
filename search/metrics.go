package search

import (
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
)

type metrics struct {
	files, skipped, bytes, matches, duplicates, errors atomic.Int64
	visible                                            bool
}

type meteredReader struct {
	io.Reader
	m *metrics
}

func (r *meteredReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.m.bytes.Add(int64(n))
	return n, err
}

func (s *Searcher) lockOutput() {
	s.outputMu.Lock()
	if s.metrics != nil && s.metrics.visible {
		fmt.Fprint(os.Stderr, "\r\x1b[K")
		s.metrics.visible = false
	}
}

func (s *Searcher) record(format string, args ...any) error {
	s.lockOutput()
	defer s.outputMu.Unlock()
	_, err := fmt.Fprintf(s.out, format, args...)
	return err
}

func (s *Searcher) diagnostic(format string, args ...any) {
	s.lockOutput()
	defer s.outputMu.Unlock()
	fmt.Fprintf(os.Stderr, format, args...)
}

func (s *Searcher) startMetrics() func() {
	start := time.Now()
	m := new(metrics)
	s.metrics = m
	var stop, done chan struct{}
	if info, err := os.Stderr.Stat(); s.Progress && err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb" {
		stop, done = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					s.outputMu.Lock()
					fmt.Fprintf(os.Stderr, "\r%d files  %.1f MiB  %d matches\x1b[K", m.files.Load(), float64(m.bytes.Load())/(1<<20), m.matches.Load())
					m.visible = true
					s.outputMu.Unlock()
				}
			}
		}()
	}
	return func() {
		if stop != nil {
			close(stop)
			<-done
			s.lockOutput()
			s.outputMu.Unlock()
		}
		if s.Stats {
			fmt.Fprintf(os.Stderr, "files=%d skipped=%d bytes=%d matches=%d duplicates=%d errors=%d elapsed=%s\n", m.files.Load(), m.skipped.Load(), m.bytes.Load(), m.matches.Load(), m.duplicates.Load(), m.errors.Load(), time.Since(start).Round(time.Microsecond))
		}
		s.metrics = nil
	}
}

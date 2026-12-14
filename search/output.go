package search

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SQLiteRecord represents a single match record
type SQLiteRecord struct {
	ID        int64    `json:"id"`
	ScanID    int64    `json:"scan_id"`
	Timestamp string   `json:"timestamp"`
	File      string   `json:"file"`
	Pattern   string   `json:"pattern"`
	Match     string   `json:"match"`
	Context   string   `json:"context"`
	Decoders  []string `json:"decoders"`
	Offset    int      `json:"offset"`
}

// SQLiteDatabase represents a JSON-based database
type SQLiteDatabase struct {
	path    string
	Scans   []ScanInfo     `json:"scans"`
	Records []SQLiteRecord `json:"records"`
}

// ScanInfo contains metadata about a scan
type ScanInfo struct {
	ID        int64    `json:"id"`
	Timestamp string   `json:"timestamp"`
	Pattern   string   `json:"pattern"`
	Paths     []string `json:"paths"`
	Options   string   `json:"options"`
}

func OpenProfile(path string, inputs []string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|readFlags, 0600)
	if err != nil {
		return nil, err
	}
	// Check the descriptor, including hard links to inputs, before truncating.
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("not a regular profile file: %q", path)
	}
	if err == nil {
		if stdin, e := os.Stdin.Stat(); e == nil && os.SameFile(info, stdin) {
			err = fmt.Errorf("profile %q conflicts with stdin", path)
		}
		for _, input := range inputs {
			if input == "" || input == "-" {
				continue
			}
			if other, e := os.Stat(input); e == nil && os.SameFile(info, other) {
				err = fmt.Errorf("profile %q conflicts with %q", path, input)
				break
			}
		}
	}
	if err == nil {
		err = f.Truncate(0)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func CheckRegularPath(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %q", path)
	}
	return nil
}

// OpenDatabase opens or creates a JSON database
func OpenDatabase(path string) (*SQLiteDatabase, error) {
	db := &SQLiteDatabase{
		path:    path,
		Scans:   make([]ScanInfo, 0),
		Records: make([]SQLiteRecord, 0),
	}

	if err := CheckRegularPath(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return db, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("invalid database %q: %w", path, err)
	}
	if db == nil {
		return nil, fmt.Errorf("null database %q", path)
	}

	return db, nil
}

// Save saves the database to disk
func (db *SQLiteDatabase) Save() error {
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	return savePrivate(db.path, data)
}

func savePrivate(path string, data []byte) error {
	if err := CheckRegularPath(path); err != nil {
		return err
	}
	// Publish only a complete, owner-only file on the same filesystem.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".flagrep-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

// AddScan adds a new scan record
func (db *SQLiteDatabase) AddScan(pattern string, paths []string, options string) int64 {
	id := int64(len(db.Scans) + 1)
	db.Scans = append(db.Scans, ScanInfo{
		ID:        id,
		Timestamp: time.Now().Format(time.RFC3339),
		Pattern:   pattern,
		Paths:     paths,
		Options:   options,
	})
	return id
}

// AddRecord adds a match record
func (db *SQLiteDatabase) AddRecord(scanID int64, file, pattern, match, context string, decoders []string, offset int) {
	id := int64(len(db.Records) + 1)
	db.Records = append(db.Records, SQLiteRecord{
		ID:        id,
		ScanID:    scanID,
		Timestamp: time.Now().Format(time.RFC3339),
		File:      file,
		Pattern:   pattern,
		Match:     match,
		Context:   context,
		Decoders:  decoders,
		Offset:    offset,
	})
}

// WatchMode monitors a directory for changes and re-scans
type WatchMode struct {
	paths []string

	searcher    *Searcher
	interval    time.Duration
	done        chan struct{}
	stopOnce    sync.Once
	lastModTime map[string]time.Time
}

// NewWatchMode creates a new watch mode handler
func NewWatchMode(paths []string, _ string, searcher *Searcher, interval time.Duration) *WatchMode {
	return &WatchMode{
		paths: paths,

		searcher: searcher,
		interval: interval,
		done:     make(chan struct{}),
	}
}

// Run starts the watch loop
func (w *WatchMode) Run() error {
	if w.interval <= 0 || w.searcher == nil {
		return fmt.Errorf("watch requires a positive interval and a searcher")
	}
	select {
	case <-w.done:
		return nil
	default:
	}
	fmt.Fprintf(os.Stderr, "Watching for changes (interval: %v)...\n", w.interval)
	if err := w.checkForChanges(); err != nil {
		return err
	}

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-w.done:
			return nil
		case <-ticker.C:
			if err := w.checkForChanges(); err != nil {
				return err
			}
		}
	}
}

// Stop stops the watch mode
func (w *WatchMode) Stop() {
	w.stopOnce.Do(func() { close(w.done) })
}

func (w *WatchMode) checkForChanges() error {
	next := make(map[string]time.Time)
	for _, path := range w.paths {
		err := filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				next[p] = info.ModTime()
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if w.lastModTime != nil && maps.Equal(w.lastModTime, next) {
		return nil
	}
	if err := w.searcher.Run(); err != nil {
		return err
	}
	w.lastModTime = next
	return nil
}

// Escape control characters without quoting ordinary paths or section names.
func TerminalText(s string) string {
	var out strings.Builder
	last := 0
	var buf [16]byte
	for i, r := range s {
		if strconv.IsPrint(r) && r != utf8.RuneError {
			continue
		}
		_, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n > 1 {
			continue
		}
		out.WriteString(s[last:i])
		quoted := strconv.AppendQuote(buf[:0], s[i:i+n])
		out.Write(quoted[1 : len(quoted)-1])
		last = i + n
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// FormatSize formats a byte size to human readable format
func FormatSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

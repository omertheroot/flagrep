package search

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/omertheroot/flagrep/decoders"
)

const (
	maxInput   = 32 << 20
	maxStates  = 4096
	maxWorkers = 64
)

var errBudget = errors.New("decoder search limit reached; results are incomplete")

type Searcher struct {
	OnlyMatching, Count, FilesWithMatches, Quiet bool
	Include, Exclude                             []string
	Stats, Progress                              bool
	MaxMatches, MaxInputMiB                      int

	Paths                       []string
	Pattern                     string
	Recursive, CaseSensitive    bool
	Concurrency, Depth          int
	Verbose                     bool
	Strict                      bool
	Expand                      bool
	ExplicitContext             bool
	Decoders                    map[string]decoders.Func
	Regexp                      *regexp.Regexp
	ContextBefore, ContextAfter int
	ExcludedDirs                []string
	JsonOutput                  bool
	EntropyThreshold            float64
	MagicTypes                  []string
	TUIMode                     bool
	MatchCollector              *MatchCollector

	literal      bool
	continuation *regexp.Regexp
	metrics      *metrics
	compileErr   error
	out          io.Writer
	color        bool
	matched      atomic.Bool
	outputMu     sync.Mutex
}

func NewSearcher(paths []string, pattern string, recursive, caseSensitive, isRegex bool, concurrency, depth, contextBefore, contextAfter int, verbose, jsonOutput bool, excludedDirs []string, entropyThreshold float64, magicTypes []string, tuiMode bool) *Searcher {
	expr := pattern
	if isRegex {
		expr = "(?m)" + expr
	} else {
		expr = regexp.QuoteMeta(expr)
	}
	if !caseSensitive {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	s := &Searcher{
		literal:    !isRegex && caseSensitive && pattern != "" && !strings.ContainsRune(pattern, utf8.RuneError),
		MaxMatches: 5, MaxInputMiB: maxInput >> 20,
		Paths: paths, Pattern: pattern, Recursive: recursive, CaseSensitive: caseSensitive,
		Concurrency: concurrency, Depth: depth, ContextBefore: contextBefore, ContextAfter: contextAfter,
		Verbose: verbose, Decoders: decoders.ForSearch(re, pattern, !caseSensitive && !isRegex), Regexp: re, compileErr: err, ExcludedDirs: excludedDirs,
		JsonOutput: jsonOutput, EntropyThreshold: entropyThreshold, MagicTypes: magicTypes, TUIMode: tuiMode, out: os.Stdout,
	}
	if !s.literal && err == nil {
		// Preserve the preceding rune for line anchors and word boundaries when resuming a regexp.
		s.continuation, s.compileErr = regexp.Compile("(?s:.)(?:" + expr + ")")
		if s.compileErr != nil && strings.Contains(expr, `\Q`) {
			// An unterminated quoted literal otherwise consumes the closing parenthesis.
			s.continuation, s.compileErr = regexp.Compile(`(?s:.)(?:` + expr + `\E)`)
		}
	}
	if tuiMode {
		s.MatchCollector = NewMatchCollector()
	}
	if info, err := os.Stdout.Stat(); err == nil {
		s.color = info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == ""
	}
	return s
}

func (s *Searcher) Validate() error {
	switch {
	case s.compileErr != nil:
		return s.compileErr
	case s.Regexp == nil:
		return errors.New("missing search pattern")
	case s.Concurrency < 1 || s.Concurrency > maxWorkers:
		return fmt.Errorf("workers must be between 1 and %d", maxWorkers)
	case s.Depth < 0 || s.ContextAfter < 0 || s.ContextBefore < 0:
		return errors.New("depth and context must be nonnegative")
	case math.IsNaN(s.EntropyThreshold) || s.EntropyThreshold < 0 || s.EntropyThreshold > 8:
		return errors.New("entropy threshold must be between 0 and 8")
	case s.MaxMatches < 0:
		return errors.New("max-matches must be nonnegative")
	case s.MaxInputMiB < 1 || s.MaxInputMiB > math.MaxInt>>20:
		return errors.New("invalid max-input-mib")
	}
	selected := false
	for _, mode := range []bool{s.JsonOutput, s.TUIMode, s.OnlyMatching, s.Count, s.FilesWithMatches, s.Quiet} {
		if selected && mode {
			return errors.New("choose only one of -json, -tui, -o, -c, -l and -q")
		}
		selected = selected || mode
	}
	for _, patterns := range [][]string{s.Include, s.Exclude} {
		for _, pattern := range patterns {
			if _, err := filepath.Match(pattern, ""); err != nil || pattern == "" {
				return fmt.Errorf("invalid file glob %q", pattern)
			}
		}
	}
	for _, name := range s.MagicTypes {
		if !strings.EqualFold(name, "unknown") && !slices.ContainsFunc(magicSignatures, func(sig MagicSignature) bool { return strings.EqualFold(sig.Name, name) }) {
			return fmt.Errorf("unknown magic type %q", name)
		}
	}
	return nil
}

func (s *Searcher) Matched() bool { return s.matched.Load() }

func (s *Searcher) Run() error {
	if err := s.Validate(); err != nil {
		return err
	}
	s.matched.Store(false)
	if s.Stats || s.Progress {
		finish := s.startMetrics()
		defer finish()
	}
	names := slices.Sorted(maps.Keys(s.Decoders))
	if len(s.Paths) == 0 {
		err := s.scan(os.Stdin, "(stdin)", names, true, 0)
		if err != nil && s.metrics != nil {
			s.metrics.errors.Add(1)
		}
		return err
	}
	var wg sync.WaitGroup
	var first error
	var errMu sync.Mutex
	report := func(err error) {
		if err == nil {
			return
		}
		if s.metrics != nil {
			s.metrics.errors.Add(1)
		}
		errMu.Lock()
		defer errMu.Unlock()
		if first == nil {
			first = err
			return
		}
		s.diagnostic("flagrep: %s\n", TerminalText(err.Error()))
	}
	jobs := make(chan inputFile)
	// Avoid multiplying large decoder frontiers by the worker count.
	var large sync.Mutex
	for range s.Concurrency {
		wg.Go(func() {
			for job := range jobs {
				report(s.processFile(job, names, &large))
			}
		})
	}
	stdinRead := false
	for _, path := range s.Paths {
		if s.Quiet && s.Matched() {
			break
		}
		if path == "-" {
			if !stdinRead {
				large.Lock()
				report(s.scan(os.Stdin, "(stdin)", names, true, 0))
				large.Unlock()
				stdinRead = true
			}
			continue
		}
		report(s.walk(path, jobs, report))
	}
	close(jobs)
	wg.Wait()
	if s.Quiet && s.Matched() && first != nil {
		s.diagnostic("flagrep: %s\n", TerminalText(first.Error()))
		return nil
	}
	return first
}

var readBuffers = sync.Pool{New: func() any { return new([32768]byte) }}

type inputFile struct {
	*os.File
	path string
}

func (s *Searcher) walk(root string, jobs chan<- inputFile, report func(error)) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		if !s.allowed(filepath.Base(root)) {
			return nil
		}
		f, err := os.OpenFile(root, readFlags, 0)
		if err != nil {
			return err
		}
		jobs <- inputFile{f, root}
		return nil
	}
	if !info.IsDir() {
		return fmt.Errorf("not a regular file: %s", root)
	}
	if slices.Contains(s.ExcludedDirs, filepath.Base(root)) {
		return nil
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return fs.WalkDir(dir.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if s.Quiet && s.Matched() {
			return fs.SkipAll
		}
		if err != nil {
			report(err)
			return nil
		}
		if d.IsDir() {
			if path != "." && (!s.Recursive || slices.Contains(s.ExcludedDirs, d.Name())) {
				return filepath.SkipDir
			}
		} else if d.Type().IsRegular() && s.allowed(d.Name()) {
			f, err := dir.OpenFile(filepath.FromSlash(path), readFlags, 0)
			if err != nil {
				report(fmt.Errorf("%s: %w", root, err))
				return nil
			}
			jobs <- inputFile{f, filepath.Join(root, path)}
		}
		return nil
	})
}

func (s *Searcher) processFile(f inputFile, names []string, large *sync.Mutex) error {
	path := f.path
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	if (info.Size() > 256<<10 || info.Size() == 0) && !s.canStream() {
		large.Lock()
		defer large.Unlock()
	}
	return s.scan(f.File, path, names, false, info.Size())
}

func (s *Searcher) allowed(name string) bool {
	matches := func(glob string) bool { ok, _ := filepath.Match(glob, name); return ok }
	if (len(s.Include) == 0 || slices.ContainsFunc(s.Include, matches)) && !slices.ContainsFunc(s.Exclude, matches) {
		return true
	}
	if s.metrics != nil {
		s.metrics.skipped.Add(1)
	}
	return false
}

func (s *Searcher) canStream() bool {
	return s.Depth == 0 && s.literal && s.EntropyThreshold == 0 && max(len(s.Pattern), s.ContextBefore, s.ContextAfter) <= 1<<20
}

func (s *Searcher) scan(r io.Reader, path string, names []string, stdin bool, size int64) (err error) {
	if s.Quiet && s.Matched() {
		return nil
	}
	run := traversal{s: s, path: path, names: names, remaining: 256 << 20, steps: 100000}
	defer func() {
		if errors.Is(err, errStop) {
			err = nil
		}
		if err == nil && s.Count && run.started {
			err = s.record("%s:%d\n", TerminalText(path), run.total)
		}
	}()
	if s.metrics != nil {
		r = &meteredReader{r, s.metrics}
	}
	if len(s.MagicTypes) > 0 {
		var header [512]byte
		n, err := io.ReadFull(r, header[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if s.Verbose {
			s.diagnostic("%q: magic %s\n", path, DetectMagic(header[:n]))
		}
		if !MatchesMagicFilter(header[:n], s.MagicTypes) {
			if s.metrics != nil {
				s.metrics.skipped.Add(1)
			}
			return nil
		}
		r = io.MultiReader(strings.NewReader(string(header[:n])), r)
	}
	if s.canStream() && (size == 0 || size >= streamBufferSize) {
		run.start()
		return run.stream(r)
	}
	limit := int64(s.MaxInputMiB) << 20
	if size < 0 || size > limit {
		return fmt.Errorf("%s: invalid input size (limit %d MiB)", path, s.MaxInputMiB)
	}
	var buf strings.Builder
	buf.Grow(int(min(size, maxInput)))
	scratch := readBuffers.Get().(*[32768]byte)
	_, err = io.CopyBuffer(&buf, io.LimitReader(r, limit+1), scratch[:])
	readBuffers.Put(scratch)
	if err != nil {
		return err
	}
	if int64(buf.Len()) > limit {
		return fmt.Errorf("%s: input exceeds %d MiB", path, s.MaxInputMiB)
	}
	text := buf.String()
	if s.EntropyThreshold > 0 {
		entropy := CalculateEntropyString(text)
		if s.Verbose {
			s.diagnostic("%q: entropy %.2f\n", path, entropy)
		}
		if entropy < s.EntropyThreshold {
			if s.metrics != nil {
				s.metrics.skipped.Add(1)
			}
			return nil
		}
	}
	run.start()
	if err := run.search(text); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if stdin && s.Depth > 0 && strings.Contains(text, "\n") {
		run.line = true
		// The line pass has no whole-file coordinates (reversal can reorder lines).
		for key, count := range run.reported {
			if key.line != 0 {
				delete(run.reported, key)
				key.line = 0
				run.reported[key] += count
			}
		}
		run.whole, run.reported = run.reported, nil
		for raw := range strings.SplitSeq(text, "\n") {
			line := strings.TrimSpace(raw)
			if line != "" {
				clear(run.reported)
				if err := run.search(line); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
		}
	}
	return nil
}

type searchState struct {
	content string
	chain   []string
}

type traversal struct {
	s                *Searcher
	path             string
	names            []string
	remaining, steps int
	line, started    bool
	total, shown     int
	whole, reported  map[matchKey]int
}

func (t *traversal) search(input string) error {
	s := t.s
	if !t.line {
		if err := t.emit(input, []string{}); err != nil {
			return err
		}
	}
	if s.Depth == 0 || input == "" {
		return nil
	}
	// A terminal-only result may later be reached by a chain that can continue.
	// Map membership tracks matching; the value tracks expansion eligibility.
	seen := map[[32]byte]bool{sha256.Sum256([]byte(input)): true}
	queue := []searchState{{content: input}}
	queued := len(input)
	limit := 4 << 20
	if len(input) > 256<<10 {
		limit = 128 << 20
	}
	for len(queue) > 0 {
		current := queue[0]
		queue[0] = searchState{}
		queue = queue[1:]
		queued -= len(current.content)
		t.remaining -= len(current.content)
		t.steps--
		if t.remaining < 0 || t.steps < 0 {
			return errBudget
		}
		for _, name := range t.names {
			if s.Quiet && s.Matched() {
				return errStop
			}
			if s.Strict && (name == "xor_bruteforce" || name == "caesar") {
				continue
			}
			decoded, err := s.Decoders[name](current.content)
			if err != nil || decoded == "" || decoded == current.content {
				continue
			}
			terminal := s.Strict && (name == "rot13" || name == "rot47" || name == "atbash")
			expand := !terminal && len(current.chain)+1 < s.Depth
			key := sha256.Sum256([]byte(decoded))
			queuedBefore, matchedBefore := seen[key]
			if matchedBefore && (queuedBefore || !expand) {
				continue
			}
			if !matchedBefore && len(seen) >= maxStates {
				return errBudget
			}
			seen[key] = expand
			chain := append(slices.Clip(current.chain), name)
			if !matchedBefore {
				if err := t.emit(decoded, chain); err != nil {
					return err
				}
			}
			if expand {
				if len(decoded) > limit-queued {
					return errBudget
				}
				queued += len(decoded)
				queue = append(queue, searchState{decoded, chain})
			}
		}
	}
	return nil
}

var errStop = errors.New("search complete")

func (t *traversal) start() {
	t.started = true
	if t.s.metrics != nil {
		t.s.metrics.files.Add(1)
	}
}

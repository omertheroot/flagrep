package search

import (
	"crypto/sha256"
	"encoding/json"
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

	"github.com/omertheroot/flagrep/decoders"
)

const (
	maxInput   = 32 << 20
	maxStates  = 4096
	maxWorkers = 64
)

var errBudget = errors.New("decoder search limit reached; results are incomplete")

type Searcher struct {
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
	compileErr                  error
	out                         io.Writer
	color                       bool
	matched                     atomic.Bool
	outputMu                    sync.Mutex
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
		Paths: paths, Pattern: pattern, Recursive: recursive, CaseSensitive: caseSensitive,
		Concurrency: concurrency, Depth: depth, ContextBefore: contextBefore, ContextAfter: contextAfter,
		Verbose: verbose, Decoders: decoders.ForSearch(re, pattern, !caseSensitive && !isRegex), Regexp: re, compileErr: err, ExcludedDirs: excludedDirs,
		JsonOutput: jsonOutput, EntropyThreshold: entropyThreshold, MagicTypes: magicTypes, TUIMode: tuiMode, out: os.Stdout,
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
	case s.TUIMode && s.JsonOutput:
		return errors.New("-json and -tui cannot be combined")
	}
	return nil
}

func (s *Searcher) Matched() bool { return s.matched.Load() }

func (s *Searcher) Run() error {
	if err := s.Validate(); err != nil {
		return err
	}
	s.matched.Store(false)
	names := slices.Sorted(maps.Keys(s.Decoders))
	if len(s.Paths) == 0 {
		return s.scan(os.Stdin, "(stdin)", names, true, 0)
	}
	var wg sync.WaitGroup
	var first error
	var errMu sync.Mutex
	report := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		defer errMu.Unlock()
		if first == nil {
			first = err
			return
		}
		fmt.Fprintln(os.Stderr, "flagrep:", TerminalText(err.Error()))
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
		if err != nil {
			report(err)
			return nil
		}
		if d.IsDir() {
			if path != "." && (!s.Recursive || slices.Contains(s.ExcludedDirs, d.Name())) {
				return filepath.SkipDir
			}
		} else if d.Type().IsRegular() {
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
	if info.Size() > 256<<10 || info.Size() == 0 {
		large.Lock()
		defer large.Unlock()
	}
	return s.scan(f.File, path, names, false, info.Size())
}

func (s *Searcher) scan(r io.Reader, path string, names []string, stdin bool, size int64) error {
	if len(s.MagicTypes) > 0 {
		var header [512]byte
		n, err := io.ReadFull(r, header[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if s.Verbose {
			fmt.Fprintf(os.Stderr, "%q: magic %s\n", path, DetectMagic(header[:n]))
		}
		if !MatchesMagicFilter(header[:n], s.MagicTypes) {
			return nil
		}
		r = io.MultiReader(strings.NewReader(string(header[:n])), r)
	}
	if size < 0 || size > maxInput {
		return fmt.Errorf("%s: invalid input size (limit %d MiB)", path, maxInput>>20)
	}
	var buf strings.Builder
	buf.Grow(int(size))
	scratch := readBuffers.Get().(*[32768]byte)
	_, err := io.CopyBuffer(&buf, io.LimitReader(r, maxInput+1), scratch[:])
	readBuffers.Put(scratch)
	if err != nil {
		return err
	}
	if buf.Len() > maxInput {
		return fmt.Errorf("%s: input exceeds %d MiB", path, maxInput>>20)
	}
	text := buf.String()
	if s.EntropyThreshold > 0 {
		entropy := CalculateEntropyString(text)
		if s.Verbose {
			fmt.Fprintf(os.Stderr, "%q: entropy %.2f\n", path, entropy)
		}
		if entropy < s.EntropyThreshold {
			return nil
		}
	}
	run := traversal{s: s, path: path, names: names, remaining: 256 << 20, steps: 100000}
	if err := run.search(text); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if stdin && s.Depth > 0 && strings.Contains(text, "\n") {
		run.line = true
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
	line             bool
	whole, reported  map[matchKey]int
}

// A decoder can change unrelated lines and shift offsets. Compare the match
// and nearby text on its own line, independently of the display context.
type matchKey struct {
	match, before, after [32]byte
}

func fingerprint(content string, a, b int) matchKey {
	const radius = 128
	before := content[max(0, a-radius):a]
	after := content[b:min(len(content), b+radius)]
	before = before[strings.LastIndexAny(before, "\r\n")+1:]
	if i := strings.IndexAny(after, "\r\n"); i >= 0 {
		after = after[:i]
	}
	return matchKey{
		match:  sha256.Sum256([]byte(content[a:b])),
		before: sha256.Sum256([]byte(strings.ReplaceAll(before, " ", ""))),
		after:  sha256.Sum256([]byte(strings.ReplaceAll(after, " ", ""))),
	}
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
				queued += len(decoded)
				if queued > limit {
					return errBudget
				}
				queue = append(queue, searchState{decoded, chain})
			}
		}
	}
	return nil
}

func (t *traversal) emit(content string, chain []string) error {
	s := t.s
	const maxMatches = 5
	matches := s.Regexp.FindAllStringIndex(content, maxMatches+1)
	if len(matches) == 0 {
		return nil
	}
	if s.Depth > 0 {
		if t.reported == nil {
			t.reported = make(map[matchKey]int)
		}
		// Keep separate occurrences in one version, but only report additional
		// occurrences when a later decoding chain finds more of the same hit.
		counts := make(map[matchKey]int)
		fresh := matches[:0]
		for _, loc := range matches {
			key := fingerprint(content, loc[0], loc[1])
			counts[key]++
			if counts[key] <= t.reported[key] {
				continue
			}
			t.reported[key] = counts[key]
			if t.whole[key] > 0 {
				t.whole[key]--
				continue
			}
			fresh = append(fresh, loc)
		}
		matches = fresh
		if len(matches) == 0 {
			return nil
		}
	}

	s.matched.Store(true)
	s.outputMu.Lock()
	defer s.outputMu.Unlock()
	for i, loc := range matches {
		if i == maxMatches {
			if !s.JsonOutput && !s.TUIMode {
				_, err := fmt.Fprintf(s.out, "%s  additional matches omitted\n", s.matchHeader(t.path, chain, -1))
				return err
			}
			break
		}
		a, b := loc[0], loc[1]
		start, end := a-min(a, s.ContextBefore), b+min(len(content)-b, s.ContextAfter)
		if s.Expand || s.TUIMode {
			const radius = 256
			left, right := min(start, max(0, a-radius)), max(end, min(len(content), b+radius))
			if s.TUIMode {
				if !s.MatchCollector.addWindow(t.path, chain, content[a:b], content[left:right], a, start-left, end-left, a-left) {
					return errors.New("TUI result limit reached")
				}
				continue
			}
			start, end = left, right
		}
		if s.JsonOutput {
			m := Match{File: t.path, Decoders: chain, Match: content[a:b], Context: content[start:end], Offset: a}
			if err := json.NewEncoder(s.out).Encode(m); err != nil {
				return err
			}
		} else if err := s.printResult(t.path, chain, content, start, a, b, end); err != nil {
			return err
		}
	}
	return nil
}

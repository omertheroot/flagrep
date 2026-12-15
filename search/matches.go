package search

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

const maxFingerprints = 200_000

// Track both the token (unrelated neighbors can change) and the compact
// line fragment (space removal can merge tokens). Neither depends on -C.
type matchKey struct {
	match, before, after [16]byte
	line                 int
	word                 int
}

func digest(text string) [16]byte {
	sum := sha256.Sum256([]byte(text))
	return [16]byte(sum[:16])
}

func fingerprints(content string, a, b int) [2]matchKey {
	const radius = 128
	before := content[max(0, a-radius):a]
	after := content[b : b+min(len(content)-b, radius)]
	before = before[strings.LastIndexAny(before, "\r\n")+1:]
	if i := strings.IndexAny(after, "\r\n"); i >= 0 {
		after = after[:i]
	}
	match := digest(content[a:b])
	line := matchKey{match: match, before: digest(strings.ReplaceAll(before, " ", "")), after: digest(strings.ReplaceAll(after, " ", ""))}
	token := line

	if i := strings.LastIndexAny(before, " \t"); i >= 0 {
		token.before = digest(before[i+1:])
	}
	if i := strings.IndexAny(after, " \t"); i >= 0 {
		token.after = digest(after[:i])
	}
	return [2]matchKey{line, token}
}

// Iterate without building an index proportional to the number of matches.
func (s *Searcher) eachMatch(text string, yield func(int, int) error) error {
	if s.literal {
		for pos := 0; ; {
			i := strings.Index(text[pos:], s.Pattern)
			if i < 0 {
				return nil
			}
			a := pos + i
			pos = a + len(s.Pattern)
			if err := yield(a, pos); err != nil {
				return err
			}
		}
	}
	pos, previous := 0, -1
	for pos <= len(text) {
		var a, b int
		if pos == 0 {
			loc := s.Regexp.FindStringIndex(text)
			if loc == nil {
				return nil
			}
			a, b = loc[0], loc[1]
		} else {
			_, width := utf8.DecodeLastRuneInString(text[:pos])
			start := pos - width
			loc := s.continuation.FindStringIndex(text[start:])
			if loc == nil {
				return nil
			}
			a, b = start+loc[0], start+loc[1]
			_, width = utf8.DecodeRuneInString(text[a:])
			a += width
		}
		if a != b || a != previous {
			if err := yield(a, b); err != nil {
				return err
			}
		}
		previous, pos = b, b
		if a == b {
			if pos == len(text) {
				break
			}
			_, width := utf8.DecodeRuneInString(text[pos:])
			pos += width
		}
	}
	return nil
}

func (t *traversal) emit(content string, chain []string) error {
	s := t.s
	t.shown = 0
	var counts map[matchKey]int
	line, word, last := 0, 1, 0
	return s.eachMatch(content, func(a, b int) error {
		if s.Depth == 0 || s.Quiet || s.FilesWithMatches {
			return t.accept(content, chain, a, b, 0)
		}
		if counts == nil {
			counts = make(map[matchKey]int)
		}
		if t.reported == nil {
			t.reported = make(map[matchKey]int)
		}
		duplicate := false
		// Use word positions rather than byte offsets: decoding a preceding
		// word can change its length without moving the hit to another word.
		for i := last; i < a; i++ {
			switch content[i] {
			case '\n':
				line++
				word = 1
			case ' ', '\t':
				if i > 0 && !strings.ContainsRune(" \t\r\n", rune(content[i-1])) {
					word++
				}
			}
		}
		last = a
		keys := fingerprints(content, a, b)
		keys[1].word = word
		for _, key := range keys {
			key.line = line
			counts[key]++
			if counts[key] <= t.reported[key] {
				duplicate = true
				continue
			}
			if t.reported[key] == 0 && len(t.reported) >= maxFingerprints {
				return errBudget
			}
			t.reported[key] = counts[key]
			key.line = 0
			if t.whole[key] > 0 {
				t.whole[key]--
				duplicate = true
			}
		}
		if duplicate {
			if s.metrics != nil {
				s.metrics.duplicates.Add(1)
			}
			return nil
		}
		return t.accept(content, chain, a, b, 0)
	})
}

func (t *traversal) accept(content string, chain []string, a, b, base int) error {
	s := t.s
	if !s.Count && s.MaxMatches > 0 && t.shown >= s.MaxMatches {
		if t.shown == s.MaxMatches && !s.JsonOutput && !s.TUIMode && !s.OnlyMatching {
			if err := s.record("%s  additional matches omitted\n", s.matchHeader(t.path, chain, -1)); err != nil {
				return err
			}
		}
		t.shown++
		if s.Depth == 0 {
			return errStop
		}
		return nil
	}
	t.shown++
	t.total++
	if t.total == 1 {
		s.matched.Store(true)
	}
	if s.metrics != nil {
		s.metrics.matches.Add(1)
	}
	switch {
	case s.Quiet:
		return errStop
	case s.FilesWithMatches:
		if err := s.record("%s\n", TerminalText(t.path)); err != nil {
			return err
		}
		return errStop
	case s.Count:
		return nil
	case s.OnlyMatching:
		return s.record("%s\n", TerminalText(content[a:b]))
	}
	offset := base + a
	start, end := a-min(a, s.ContextBefore), b+min(len(content)-b, s.ContextAfter)
	if s.Expand || s.TUIMode {
		left, right := min(start, max(0, a-256)), max(end, b+min(len(content)-b, 256))
		if s.TUIMode {
			if !s.MatchCollector.addWindow(t.path, chain, content[a:b], content[left:right], offset, start-left, end-left, a-left) {
				return errors.New("TUI result limit reached")
			}
			return nil
		}
		start, end = left, right
	}
	s.lockOutput()
	defer s.outputMu.Unlock()
	if s.JsonOutput {
		return json.NewEncoder(s.out).Encode(Match{File: t.path, Decoders: chain, Match: content[a:b], Context: content[start:end], Offset: offset})
	}
	return s.printResult(t.path, chain, content, start, a, b, end, offset)
}

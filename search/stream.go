package search

import (
	"bytes"
	"errors"
	"io"
	"math"
)

const streamBufferSize = 64 << 10

// stream searches for a nonempty, case-sensitive literal at depth zero.
func (t *traversal) stream(r io.Reader) error {
	s := t.s
	pattern := []byte(s.Pattern)
	before, after := s.ContextBefore, s.ContextAfter
	textOnly := s.Count || s.Quiet || s.FilesWithMatches || s.OnlyMatching
	if textOnly {
		before, after = 0, 0
	} else {
		if s.TUIMode || s.Expand {
			before, after = max(before, 256), max(after, 256)
		}
		// Keep one extra byte at each edge to detect a truncated CLI preview.
		if !s.JsonOutput && !s.TUIMode {
			before++
			after++
		}
	}
	// Leave at least half the buffer free after retaining a full match window.
	buf := make([]byte, max(streamBufferSize, 2*(before+len(pattern)+after)))
	base, used, next := 0, 0, 0
	for {
		if s.Quiet && s.Matched() {
			return errStop
		}
		n, err := r.Read(buf[used:])
		used += n
		if used > math.MaxInt-base {
			return errors.New("input exceeds supported byte offset")
		}
		// Until EOF, defer starts that could still need more right context.
		end := used
		if err == nil {
			end -= after
		}
		var content string
		left := 0
		for next+len(pattern) <= end {
			i := bytes.Index(buf[next:end], pattern)
			if i < 0 {
				next = end - len(pattern) + 1
				break
			}
			a := next + i
			next = a + len(pattern)
			if textOnly {
				if e := t.accept(s.Pattern, []string{}, 0, len(pattern), base+a); e != nil {
					return e
				}
				continue
			}
			// Snapshot only on a hit, sharing the string across this read's matches.
			if content == "" {
				left = max(0, a-before)
				content = string(buf[left:used])
			}
			if e := t.accept(content, []string{}, a-left, next-left, base+left); e != nil {
				return e
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if used == len(buf) {
			// Keep left context for the first untested start, not a new search prefix.
			drop := next - before
			used = copy(buf, buf[drop:])
			base += drop
			next -= drop
		}
	}
}

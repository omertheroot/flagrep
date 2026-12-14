package tui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/omertheroot/flagrep/search"
)

func (t *TUI) render() {
	f := t.frame()
	if t.helpMode {
		f.help()
	} else {
		t.results(f)
	}
	t.display(f)
}

func decoderPreview(names []string, width int) string {
	if len(names) == 0 {
		return "plain"
	}
	var b strings.Builder
	for i, name := range names {
		if i > 0 {
			b.WriteString(" → ")
		}
		if b.Len() >= width*4 {
			break
		}
		b.WriteString(truncate(name, width*4-b.Len()))
	}
	return b.String()
}

var shortNames = strings.NewReplacer(
	"hex_without_spaces", "hex", "hex_with_spaces", "hex pairs", "hex_with_prefix", "0x hex",
	"space_removal", "unspace", "xor_bruteforce", "xor", "unicode_escape", "unicode", "base64_url", "base64url",
)

func (t *TUI) results(f *tuiFrame) {
	count := len(t.filteredIdx)
	position := fmt.Sprintf("%d / %d", min(count, t.currentIndex+1), count)
	title := "Results"
	if t.Pattern != "" {
		title = "Search   " + t.Pattern
	}
	stats := fmt.Sprintf("%d matches", len(t.matches))
	if len(t.matches) == 1 {
		stats = "1 match"
	}
	if t.fileCount > 1 {
		stats += fmt.Sprintf("  ·  %d files", t.fileCount)
	}
	if t.appliedQuery != "" {
		stats = fmt.Sprintf("%d of %d matches", count, len(t.matches))
	}

	// Reserve a single result even when the terminal is only a few rows tall.
	y := 0
	if f.height >= 4 {
		f.header(title, stats)
		y++
	}
	if f.height >= 6 || (t.searchMode && f.height >= 3) {
		switch {
		case t.searchMode:
			f.prompt(y, "/", t.searchQuery, "Filter files, decoders or text")
		case t.statusMessage != "":
			f.put(y, 1, f.width-2, accent, t.statusMessage)
		default:
			available := f.width - len(position) - 4
			if t.appliedQuery != "" {
				f.put(y, 1, available, accent, "Filter: "+t.appliedQuery)
			} else if t.fileCount == 1 && count > 0 {
				f.put(y, 1, available, subtle, t.matches[t.filteredIdx[0]].File)
			} else {
				f.put(y, 1, available, subtle, "All results")
			}
			f.put(y, f.width-len(position)-1, len(position), subtle, position)
		}
		y++
	}
	t.statusMessage = ""
	bottom := f.height
	if f.height > 1 {
		bottom--
		if t.searchMode {
			f.keys("Enter", "apply", "Esc", "cancel")
		} else if count == 0 {
			f.keys("Esc", "clear", "/", "filter", "q", "quit")
		} else {
			f.keys("↑↓", "move", "Enter", "expand", "/", "filter", "?", "help", "q", "quit", "h", "hex", "d", "decode", "e", "export", "y", "copy", "o", "open")
		}
	}
	if count == 0 {
		middle := y + max(0, (bottom-y-2)/2)
		f.put(middle, 1, f.width-1, label, "No matching results")
		if middle+1 < bottom {
			f.put(middle+1, 1, f.width-1, subtle, "Press Esc to clear the filter or / to try another.")
		}
		return
	}
	m := t.matches[t.filteredIdx[t.currentIndex]]
	width := f.width
	if bottom-y >= 16 {
		y++
	}
	if f.width >= 108 && bottom-y >= 13 {
		width -= min(52, f.width/3)
		f.inspector(m, y, width, bottom-y)
	} else if bottom-y >= 10 && f.width >= 38 {
		bottom -= 4
		f.summary(m, bottom)
	}
	cols := columns(width, count, t.fileCount > 1)
	if bottom-y >= 4 {
		cols.heading(f, y)
		y++
	}
	t.pageSize = max(1, bottom-y)
	t.top = max(0, min(t.top, count-t.pageSize))
	if t.currentIndex < t.top {
		t.top = t.currentIndex
	}
	if t.currentIndex >= t.top+t.pageSize {
		t.top = t.currentIndex - t.pageSize + 1
	}
	for i := t.top; i < min(count, t.top+t.pageSize); i++ {
		cols.result(f, y+i-t.top, i, t.matches[t.filteredIdx[i]], i == t.currentIndex)
	}
}

type table struct{ width, num, file, offset, decoder int }

func columns(width, count int, multi bool) table {
	c := table{width: width}
	if width >= 30 {
		c.num = len(strconv.Itoa(count)) + 2
	}
	if multi && width >= 52 {
		c.file = min(26, width/4)
	}
	if width >= 64 {
		c.offset = 10
	}
	if width >= 36 {
		c.decoder = min(19, width/3)
	}
	return c
}

func (c table) heading(f *tuiFrame, y int) {
	x := 2
	for _, col := range []struct {
		width int
		name  string
	}{{c.num, "#"}, {c.file, "FILE"}, {c.offset, "BYTE"}, {c.decoder, "DECODER"}} {
		f.put(y, x, col.width, label, col.name)
		x += col.width
	}
	f.put(y, x, c.width-x, label, "CONTEXT")
}

func (c table) result(f *tuiFrame, y, i int, m search.Match, selected bool) {
	muted, decoder, normal, hit := subtle, violet, "", gold
	if selected {
		muted, decoder, normal, hit = focus, focus, focus, focusHit
		f.band(y, 0, c.width, focus)
		f.put(y, 0, 1, focusHit, "▸")
	}
	x := 2
	if c.width < 12 {
		x = 1
	}
	if c.num > 0 {
		f.put(y, x, c.num-1, muted, strconv.Itoa(i+1))
		x += c.num
	}
	if c.file > 0 {
		f.put(y, x, c.file-2, normal, filepath.Base(m.File))
		x += c.file
	}
	if c.offset > 0 {
		f.put(y, x, c.offset-1, muted, strconv.Itoa(m.Offset))
		x += c.offset
	}
	if c.decoder > 0 {
		if len(m.Decoders) == 0 {
			decoder = muted
		}
		f.put(y, x, c.decoder-2, decoder, shortNames.Replace(decoderPreview(m.Decoders, c.decoder)))
		x += c.decoder
	}
	f.snippet(y, x, c.width-x-1, m, normal, hit)
}

// Allocate space to the hit first. Long prefixes must not push it off-screen.
func (f *tuiFrame) snippet(y, x, width int, m search.Match, normal, hit string) {
	if width <= 0 {
		return
	}
	pos := min(m.ContextIndex(false), len(m.Context))
	before := m.Context[max(0, pos-width*4):pos]
	before = before[strings.LastIndexAny(before, "\r\n")+1:]
	end := min(len(m.Context), pos+len(m.Match))
	after := m.Context[end:min(len(m.Context), end+4*width)]
	if i := strings.IndexAny(after, "\r\n"); i >= 0 {
		after = after[:i]
	}
	matched := preview(m.Match, width)
	if m.Match == "" {
		matched = "∅"
	}
	left := tail(before, min(width/3, width-cells(matched)))
	n := f.put(y, x, width, normal, left)
	n += f.put(y, x+n, width-n, hit, matched)
	f.put(y, x+n, width-n, normal, after)
}

func (f *tuiFrame) summary(m search.Match, y int) {
	f.put(y, 1, f.width-2, subtle, strings.Repeat("─", f.width-2))
	info := fmt.Sprintf("byte %d  ·  %d B", m.Offset, len(m.Match))
	f.put(y+1, 2, f.width-len(info)-6, accent, m.File)
	f.put(y+1, f.width-len(info)-2, len(info), subtle, info)
	f.put(y+2, 2, f.width-4, violet, decoderPreview(m.Decoders, f.width))
	f.snippet(y+3, 2, f.width-4, m, "", gold)
}

func (f *tuiFrame) inspector(m search.Match, y, x, height int) {
	w := f.width - x - 4
	for row := 0; row < min(height, 24); row++ {
		f.put(y+row, x, 1, subtle, "│")
	}
	x += 2
	f.put(y, x, w, accent, "SELECTION")
	f.put(y+1, x, w, "", m.File)
	f.put(y+2, x, w, subtle, fmt.Sprintf("Byte %d  ·  %d bytes", m.Offset, len(m.Match)))
	f.put(y+4, x, w, label, "DECODER CHAIN")
	if len(m.Decoders) == 0 {
		f.put(y+5, x, w, subtle, "Plain text")
	}
	n := min(len(m.Decoders), min(4, height-11))
	for i := 0; i < n; i++ {
		f.put(y+5+i, x, 3, subtle, strconv.Itoa(i+1))
		f.put(y+5+i, x+3, w-3, violet, m.Decoders[i])
	}
	row := y + 6 + max(1, n)
	if n < len(m.Decoders) {
		f.put(row-1, x, w, subtle, fmt.Sprintf("+ %d more steps", len(m.Decoders)-n))
	}
	f.put(row, x, w, label, "MATCH")
	f.put(row+1, x, w, gold, m.Match)
	f.put(row+3, x, w, label, "CONTEXT")
	line := row + 4
	// In taller panes show adjacent lines from the compact context too.
	if line+2 < y+height {
		pos := min(len(m.Context), m.ContextIndex(false))
		prefix := m.Context[max(0, pos-4*w):pos]
		if i := strings.LastIndexByte(prefix, '\n'); i >= 0 {
			prev := strings.TrimRight(prefix[:i], "\r\n")
			f.put(line, x, w, subtle, tail(prev[strings.LastIndexByte(prev, '\n')+1:], w))
			line++
		}
		f.snippet(line, x, w, m, "", gold)
		end := min(len(m.Context), pos+len(m.Match))
		suffix := m.Context[end:min(len(m.Context), end+4*w)]
		if _, next, ok := strings.Cut(suffix, "\n"); ok {
			next, _, _ = strings.Cut(strings.TrimLeft(next, "\r\n"), "\n")
			line++
			f.put(line, x, w, subtle, strings.TrimSuffix(next, "\r"))
		}
	} else {
		f.snippet(line, x, w, m, "", gold)
	}
	if line+2 < y+height {
		f.put(line+2, x, w, subtle, "Enter to show more")
	}
}

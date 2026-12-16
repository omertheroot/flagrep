package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/omertheroot/flagrep/search"
)

func splitText(text string, limit int) (string, string) {
	n := min(len(text), limit)
	for n > 0 && n < len(text) && limit-n < utf8.UTFMax && !utf8.RuneStart(text[n]) {
		n--
	}
	if limit-n == utf8.UTFMax {
		n = limit
	}
	if n == 0 && len(text) > 0 {
		_, n = utf8.DecodeRuneInString(text)
	}
	return text[:n], text[n:]
}

// Break on actual line endings, but measure every other control byte by
// its escaped width. Keep the raw byte position for the hex view and hit.
func textRow(s string, width int) (string, int) {
	used := 0
	for i, r := range s {
		if r == '\n' {
			return strings.TrimSuffix(s[:i], "\r"), i + 1
		}
		n := runeWidth(r)
		if r < ' ' || r >= 127 {
			_, size := utf8.DecodeRuneInString(s[i:])
			n = cells(search.TerminalText(s[i : i+size]))
		}
		if i > 0 && (used+n > width || i >= 4*width) {
			return s[:i], i
		}
		used += n
	}
	return s, len(s)
}

func (f *tuiFrame) textLine(y int, text string, a, b int) {
	start, end := max(0, min(a, len(text))), max(0, min(b, len(text)))
	if end > start {
		f.put(y, 0, 1, accent, "▸")
	}
	x := 2
	if f.width < 6 {
		x = 0
	}
	x += f.put(y, x, f.width-x, "", text[:start])
	x += f.put(y, x, f.width-x, gold, text[start:end])
	f.put(y, x, f.width-x, "", text[end:])
}

func (f *tuiFrame) hexLine(y int, data string, offset, a, b int) int {
	margin := 10
	if f.width < 24 {
		margin = 0
	}
	n := min(16, max(1, (f.width-margin-2)/4))
	if n >= 8 && n < 16 {
		n = 8
	}
	if margin > 0 {
		f.put(y, 1, 8, subtle, fmt.Sprintf("%08x", offset))
	}
	for i := 0; i < min(len(data), n); i++ {
		style := ""
		if a <= i && i < b {
			style = gold
		}
		f.put(y, margin+3*i, 2, style, fmt.Sprintf("%02x", data[i]))
		ch := "·"
		if data[i] >= 32 && data[i] < 127 {
			ch = string(data[i])
		}
		f.put(y, margin+3*n+1+i, 1, style, ch)
	}
	return min(n, len(data))
}

func (t *TUI) details(m search.Match, hexView bool) {
	text := m.ExpandedContext()
	a := m.ContextIndex(true)
	b := a + len(m.Match)
	var back []int
	start := 0
	for t.running {
		f := t.frame()
		title := "Expanded context"
		if hexView {
			title = "Hex view"
		}
		y := 0
		if f.height >= 4 {
			f.header(title, fmt.Sprintf("Byte %d  ·  %d B", m.Offset, len(m.Match)))
			f.put(1, 1, f.width-2, accent, m.File)
			y = 2
		}
		if f.height >= 7 {
			f.put(2, 1, f.width-2, violet, decoderPreview(m.Decoders, f.width))
			y = 4
		}
		next := start
		for ; y < max(1, f.height-1) && next < len(text); y++ {
			if hexView {
				next += f.hexLine(y, text[next:], m.Offset-a+next, a-next, b-next)
			} else {
				part, n := textRow(text[next:], max(1, f.width-4))
				f.textLine(y, part, a-next, b-next)
				next += n
			}
		}
		if f.height > 1 {
			keys := []string{"Esc", "back"}
			if next < len(text) {
				keys = append(keys, "Space", "more")
			}
			if len(back) > 0 {
				keys = append(keys, "p", "previous")
			}
			toggle := "hex"
			if hexView {
				toggle = "text"
			}
			f.keys(append(keys, "h", toggle, "y", "copy match")...)
		}
		t.display(f)
		switch t.readKey() {
		case ' ', 'n', keyNext, keyDown, 'j':
			if next >= len(text) {
				return
			}
			back = append(back, start)
			start = next
		case 'p', keyPrev, keyUp, 'k':
			if len(back) > 0 {
				start = back[len(back)-1]
				back = back[:len(back)-1]
			}
		case 'h', 'H':
			hexView = !hexView
			start = 0
			back = nil
		case 'y', 'Y':
			t.statusMessage = copyText(t.ctx, m.Match)
			return
		case keyResize:
		default:
			return
		}
	}
}

package tui

import (
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/omertheroot/flagrep/search"
)

// Styles use the terminal's own background except for the header, selection
// and key bar. Keep selection and hit emphasis visible without color too.
const (
	reset    = "\x1b[0m"
	bar      = "48;5;236;38;5;252"
	brand    = "1;48;5;80;38;5;234"
	accent   = "1;38;5;80"
	subtle   = "38;5;245"
	label    = "1;38;5;248"
	violet   = "38;5;147"
	gold     = "1;38;5;221"
	focus    = "48;5;24;38;5;231"
	focusHit = "1;48;5;24;38;5;228"
	keycap   = "1;48;5;236;38;5;80"
)

type tuiFrame struct {
	out           strings.Builder
	width, height int
	noColor       bool
}

func (t *TUI) frame() *tuiFrame {
	w, h := t.size()
	if w == 0 {
		w = 80
	}
	if h == 0 {
		h = 24
	}
	f := &tuiFrame{width: max(1, min(w, 1024)), height: max(1, min(h, 512)), noColor: t.noColor}
	f.out.WriteString("\x1b[H\x1b[J")
	return f
}

func (t *TUI) display(f *tuiFrame) {
	if _, err := os.Stdout.WriteString(f.out.String()); err != nil {
		t.fail(err)
	}
}

// Estimate terminal columns for common wide glyphs and combining marks.
func runeWidth(r rune) int {
	if r < 0x300 {
		return 1
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
		return 0
	}
	switch {
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0xa4cf, r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff, r >= 0xfe10 && r <= 0xfe6f, r >= 0xff01 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1faff, r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

func cells(s string) int {
	n := 0
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

func cut(s string, width int) string {
	if width <= 0 {
		return ""
	}
	for i, r := range s {
		width -= runeWidth(r)
		if width < 0 {
			return s[:i]
		}
	}
	return s
}

// Cap bytes before escaping, even for a line full of zero-width characters.
func truncate(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	if limit < 3 {
		return ".."[:limit]
	}
	n := limit - 3
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func preview(s string, width int) string {
	if width <= 0 {
		return ""
	}
	text := search.TerminalText(truncate(s, width*4))
	if len(cut(text, width)) < len(text) {
		return cut(text, width-1) + "…"
	}
	return text
}

func tail(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if len(s) > width*4 {
		s = s[len(s)-width*4:]
	}
	s = search.TerminalText(s)

	i := len(s)
	for i > 0 {
		r, n := utf8.DecodeLastRuneInString(s[:i])
		width -= runeWidth(r)
		if width < 0 {
			break
		}
		i -= n
	}
	return s[i:]
}

// Position each field independently: ANSI styling never consumes a column,
// and untrusted text can only reach the terminal through preview.
func (f *tuiFrame) put(y, x, width int, style, text string) int {
	width = min(width, f.width-x)
	if y < 0 || y >= f.height || x < 0 || width <= 0 || text == "" {
		return 0
	}
	text = preview(text, width)
	if f.noColor {
		switch style {
		case focus, brand:
			style = "7"
		case focusHit:
			style = "1;7;4"
		case accent, label, gold, keycap:
			style = "1"
		default:
			style = ""
		}
	}
	fmt.Fprintf(&f.out, "\x1b[%d;%dH", y+1, x+1)
	if style != "" {
		f.out.WriteString("\x1b[" + style + "m")
	}
	f.out.WriteString(text)
	if style != "" {
		f.out.WriteString(reset)
	}
	return cells(text)
}

func (f *tuiFrame) band(y, x, width int, style string) {
	if width > 0 {
		f.put(y, x, width, style, strings.Repeat(" ", width))
	}
}

func (f *tuiFrame) header(title, stats string) {
	f.band(0, 0, f.width, bar)
	f.put(0, 0, 11, brand, "  FLAGREP  ")
	right := f.width - 2 - cells(stats)
	if right < 24 {
		right = f.width
	} else {
		f.put(0, right, f.width-right, keycap, stats)
	}
	f.put(0, 13, right-15, bar, title)
}

func (f *tuiFrame) keys(pairs ...string) {
	y := f.height - 1
	f.band(y, 0, f.width, bar)
	x := 1
	for i := 0; i+1 < len(pairs); i += 2 {
		key, action := pairs[i], pairs[i+1]
		if x+cells(key)+cells(action)+1 > f.width && i != 0 {
			continue
		}
		x += f.put(y, x, f.width-x, keycap, key) + 1
		x += f.put(y, x, f.width-x, bar, action) + 2
	}
}

func (f *tuiFrame) prompt(y int, name, value, hint string) {
	x := 1 + f.put(y, 1, f.width-2, accent, name+"  ")
	width := f.width - x - 1
	x += f.put(y, x, width, "", tail(value, width))
	f.put(y, x, 1, accent, "▏")
	if value == "" {
		f.put(y, x+1, width-1, subtle, hint)
	}
}

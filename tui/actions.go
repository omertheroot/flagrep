package tui

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/omertheroot/flagrep/decoders"
)

func (f *tuiFrame) help() {
	f.header("Keyboard shortcuts", "Help")
	groups := []struct {
		title string
		rows  [][2]string
	}{
		{"NAVIGATION", [][2]string{{"↑ ↓   j k", "Move selection"}, {"n p", "Next / previous page"}, {"g G", "First / last result"}, {"/", "Filter results"}, {"Esc", "Clear filter"}}},
		{"MATCH ACTIONS", [][2]string{{"Enter  x", "Expand context"}, {"h", "Hex view"}, {"d", "Decoder playground"}, {"y", "Copy match"}, {"o", "Open in editor"}, {"e", "Export filtered results"}}},
	}
	y := 2
	for i, group := range groups {
		x := 2
		if f.width >= 78 {
			x += i * (f.width / 2)
			y = 2
		}
		f.put(y, x, f.width-x, accent, group.title)
		y++
		for _, row := range group.rows {
			f.put(y, x, 10, gold, row[0])
			f.put(y, x+11, f.width-x-11, "", row[1])
			y++
		}
		y++
	}
	f.put(y, 2, f.width-4, subtle, "In details: Space for more, p for previous, h to switch text / hex.")
	f.keys("Any key", "return to results")
}

func (t *TUI) showDecoderPlayground(text string) {
	const maxText = 64 << 10
	if len(text) > maxText {
		t.statusMessage = "Context too large for playground (64 KiB limit)"
		return
	}
	registry := decoders.Default()
	names := slices.Sorted(maps.Keys(registry))
	index := 0
	var history []string
	message := ""
	for t.running {
		f := t.frame()
		f.header("Decoder playground", fmt.Sprintf("%d steps", len(history)))
		f.put(1, 1, f.width-2, accent, "CURRENT TEXT")
		f.put(2, 1, f.width-2, "", text)
		cols := max(1, min(3, f.width/28))
		rows := max(1, min(f.height-6, (len(names)+cols-1)/cols))
		start := index / (rows * cols) * (rows * cols)
		for i := start; i < min(start+rows*cols, len(names)); i++ {
			x := (i - start) / rows * (f.width / cols)
			y := 4 + (i-start)%rows
			style, prefix := violet, "  "
			if i == index {
				style, prefix = focus, "▸ "
				f.band(y, x, f.width/cols, focus)
			}
			f.put(y, x, f.width/cols, style, prefix+names[i])
		}
		f.put(f.height-2, 1, f.width-2, gold, message)
		message = ""
		f.keys("Enter", "apply", "u", "undo", "c", "copy", "q", "back", "↑↓", "move")
		t.display(f)
		switch t.readKey() {
		case 'q', 'Q', 27:
			return
		case 'j', 'J', keyDown:
			index = min(index+1, len(names)-1)
		case 'k', 'K', keyUp:
			index = max(index-1, 0)
		case keyRight:
			index = min(index+rows, len(names)-1)
		case keyLeft:
			index = max(index-rows, 0)
		case '\r', '\n':
			result, err := registry[names[index]](text)
			if err != nil || result == "" || result == text {
				message = "No change"
				continue
			}
			if len(result) > maxText {
				message = "Result exceeds 64 KiB"
				continue
			}
			if len(history) == 32 {
				history = slices.Delete(history, 0, 1)
			}
			history = append(history, text)
			text = strings.Clone(result)
		case 'u', 'U':
			if n := len(history); n > 0 {
				text = history[n-1]
				history = slices.Delete(history, n-1, n)
			}
		case 'c', 'C':
			message = copyText(t.ctx, text)
		}
	}
}

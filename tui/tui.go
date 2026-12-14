package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/omertheroot/flagrep/search"
)

type TUI struct {
	Pattern                                  string
	fileCount, top                           int
	noColor                                  bool
	matches                                  []search.Match
	filteredIdx                              []int
	currentIndex, pageSize                   int
	running, searchMode, helpMode            bool
	searchQuery, appliedQuery, statusMessage string
	ctx                                      context.Context
	input                                    *bufio.Reader
	sequence                                 func(bool)
	size                                     func() (int, int)
	edit                                     func(string)
	err                                      error
}

func New(matches []search.Match) *TUI {
	t := &TUI{matches: matches, filteredIdx: make([]int, len(matches)), pageSize: 8, running: true, ctx: context.Background()}
	files := make(map[string]struct{})
	for i := range matches {
		t.filteredIdx[i] = i
		files[matches[i].File] = struct{}{}
	}
	t.fileCount = len(files)
	t.noColor = os.Getenv("NO_COLOR") != ""
	t.size = func() (int, int) { return 80, 24 }
	return t
}

func (t *TUI) Run() error {
	if len(t.matches) == 0 {
		_, err := fmt.Println("No matches found.")
		return err
	}
	return runInteractive(t)
}

func (t *TUI) fail(err error) {
	t.running = false
	if !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		t.err = err
	}
}

const (
	keyUp rune = -1 - iota
	keyDown
	keyRight
	keyLeft
	keyResize
	keyPrev
	keyNext
	keyUnknown
	keyPaste
)

// Consume one complete CSI or SS3 sequence, not an arbitrary read-sized chunk.
func (t *TUI) escapeKey() (rune, error) {
	if t.sequence != nil {
		t.sequence(true)
		defer t.sequence(false)
	}
	first, err := t.input.Peek(1)
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.EOF) {
		return 27, nil
	}
	if err != nil {
		return 0, err
	}
	if first[0] != '[' && first[0] != 'O' {
		return 27, nil
	}
	t.input.ReadByte()
	var seq strings.Builder
	for {
		b, err := t.input.ReadByte()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return keyUnknown, nil
		}
		if err != nil {
			return 0, err
		}
		if seq.Len() < 32 {
			seq.WriteByte(b)
		}
		if b >= 0x40 && b <= 0x7e {
			break
		}
	}
	switch seq.String() {
	case "A":
		return keyUp, nil
	case "B":
		return keyDown, nil
	case "C":
		return keyRight, nil
	case "D":
		return keyLeft, nil
	case "5~":
		return keyPrev, nil
	case "6~":
		return keyNext, nil
	case "200~":
		return keyPaste, nil
	}
	return keyUnknown, nil
}

var errResize = errors.New("terminal resized")

func (t *TUI) readKey() rune {
	for t.running {
		key, _, err := t.input.ReadRune()
		if errors.Is(err, errResize) {
			return keyResize
		}
		if err == nil && key == 27 {
			key, err = t.escapeKey()
		}
		if err == nil && key == keyPaste {
			// Never interpret pasted text as commands (editor, export, etc.).
			const end = "\x1b[201~"
			for {
				var data []byte
				data, err = t.input.Peek(len(end))
				if err != nil {
					break
				}
				if string(data) == end {
					t.input.Discard(len(end))
					break
				}
				var r rune
				r, _, err = t.input.ReadRune()
				if err != nil {
					break
				}
				if r == 3 {
					t.running = false
					break
				}
				if t.searchMode && unicode.IsPrint(r) {
					t.searchQuery = editText(t.searchQuery, r)
				}
			}
			if err != nil {
				t.fail(err)
			}
			if t.searchMode {
				return keyUnknown
			}
			continue
		}
		if err != nil {
			t.fail(err)
			break
		}
		if key == 3 || key == 4 || key == 26 {
			t.running = false
			break
		}
		return key
	}
	return keyUnknown
}

func editText(s string, key rune) string {
	if key == 127 || key == 8 {
		_, n := utf8.DecodeLastRuneInString(s)
		return s[:len(s)-n]
	}
	if unicode.IsPrint(key) && len(s)+utf8.RuneLen(key) <= 4096 {
		return s + string(key)
	}
	return s
}

func (t *TUI) handleInput() {
	key := t.readKey()
	if key == keyResize {
		return
	}
	if t.helpMode {
		t.helpMode = false
		return
	}
	if t.searchMode {
		switch key {
		case 27:
			t.searchMode = false
			t.searchQuery = t.appliedQuery
		case '\n', '\r':
			t.searchMode = false
			t.applyFilter()
		default:
			t.searchQuery = editText(t.searchQuery, key)
		}
		return
	}
	switch key {
	case 'q', 'Q':
		t.running = false
	case 'j', 'J', keyDown:
		t.moveDown()
	case 'k', 'K', keyUp:
		t.moveUp()
	case 'g':
		t.currentIndex = 0
	case 'G':
		t.currentIndex = max(0, len(t.filteredIdx)-1)
	case 'n', 'N', keyNext:
		t.nextPage()
	case 'p', 'P', keyPrev:
		t.prevPage()
	case '/':
		t.searchMode = true
		t.searchQuery = ""
	case 27:
		if t.appliedQuery != "" {
			t.clearFilter()
		}
	case '?':
		t.helpMode = true
	case 'e', 'E':
		t.exportResults()
	default:
		if t.currentIndex < 0 || t.currentIndex >= len(t.filteredIdx) {
			return
		}
		m := t.matches[t.filteredIdx[t.currentIndex]]
		switch key {
		case '\n', '\r', keyRight, 'x', 'X':
			t.details(m, false)
		case 'h', 'H':
			t.details(m, true)
		case 'd', 'D':
			t.showDecoderPlayground(m.Context)
		case 'y', 'Y':
			t.statusMessage = copyText(t.ctx, m.Match)
		case 'o', 'O':
			t.edit(m.File)
		}
	}
}

func (t *TUI) moveUp()   { t.currentIndex = max(0, t.currentIndex-1) }
func (t *TUI) moveDown() { t.currentIndex = max(0, min(t.currentIndex+1, len(t.filteredIdx)-1)) }
func (t *TUI) nextPage() {
	t.currentIndex = max(0, min(t.currentIndex+t.pageSize, len(t.filteredIdx)-1))
}
func (t *TUI) prevPage() { t.currentIndex = max(0, t.currentIndex-t.pageSize) }

func (t *TUI) applyFilter() {
	if t.searchQuery == "" {
		t.clearFilter()
		return
	}
	// Compile once per submitted literal instead of allocating lowercase copies
	// of every file, match and context (which can be many MiB each).
	query, err := regexp.Compile("(?i)" + regexp.QuoteMeta(t.searchQuery))
	if err != nil {
		t.statusMessage = "Invalid filter"
		t.searchQuery = t.appliedQuery
		return
	}
	t.appliedQuery = t.searchQuery
	t.filteredIdx = t.filteredIdx[:0]
	for i, m := range t.matches {
		if query.MatchString(m.File) || query.MatchString(m.Match) || query.MatchString(m.Context) || slices.ContainsFunc(m.Decoders, query.MatchString) {
			t.filteredIdx = append(t.filteredIdx, i)
		}
	}
	t.currentIndex = 0
	t.statusMessage = ""
}

func (t *TUI) clearFilter() {
	selected := 0
	if t.currentIndex < len(t.filteredIdx) {
		selected = t.filteredIdx[t.currentIndex]
	}
	t.searchQuery, t.appliedQuery = "", ""
	t.filteredIdx = t.filteredIdx[:len(t.matches)]
	for i := range t.matches {
		t.filteredIdx[i] = i
	}
	t.currentIndex = selected
	t.statusMessage = "Filter cleared"
}

func copyText(ctx context.Context, text string) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, args := range [][]string{{"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}, {"wl-copy"}, {"pbcopy"}} {
		path, err := exec.LookPath(args[0])
		if err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, path, args[1:]...)
		cmd.Stdin = strings.NewReader(text)
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			return "Failed to copy to clipboard"
		}
		return "Copied to clipboard"
	}
	return "No clipboard tool found"
}

func runEditor(ctx context.Context, tty *os.File, path string) error {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "vim"
	}
	// An absolute operand cannot be parsed as a +command or -option.
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, editor, abs)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	return cmd.Run()
}

func (t *TUI) exportResults() {
	name := ""
	for t.running {
		f := t.frame()
		f.header("Export", fmt.Sprintf("%d results", len(t.filteredIdx)))
		f.put(2, 2, f.width-4, subtle, "Save filtered results to a new file")
		f.prompt(4, "File", name, "flagrep_results.txt")
		f.keys("Enter", "save", "Esc", "cancel")
		t.display(f)
		key := t.readKey()
		switch key {
		case 27:
			return
		case '\r', '\n':
			name = strings.TrimSpace(name)
			if name == "" {
				name = "flagrep_results.txt"
			}
			if err := t.exportFile(name); err != nil {
				t.statusMessage = "Export failed: " + err.Error()
			} else {
				t.statusMessage = fmt.Sprintf("Exported %d results to %s", len(t.filteredIdx), name)
			}
			return
		default:
			name = editText(name, key)
		}
	}
}

func (t *TUI) exportFile(name string) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(file)
	// bufio.Writer retains the first write error and returns it from Flush.
	field := func(text string) {
		for len(text) > 0 {
			part, rest := splitText(text, 8192)
			if _, err := w.WriteString(search.TerminalText(part)); err != nil {
				return
			}
			text = rest
		}
	}
	for _, idx := range t.filteredIdx {
		m := t.matches[idx]
		w.WriteString("File: ")
		field(m.File)
		w.WriteString("\nDecoders: ")
		if len(m.Decoders) == 0 {
			w.WriteString("None")
		}
		for i, name := range m.Decoders {
			if i > 0 {
				w.WriteString(" -> ")
			}
			field(name)
		}
		w.WriteString("\nMatch: ")
		field(m.Match)
		w.WriteString("\nContext: ")
		field(m.Context)
		if _, err := fmt.Fprintf(w, "\nOffset: %d\n\n", m.Offset); err != nil {
			break
		}
	}
	return errors.Join(w.Flush(), file.Close())
}

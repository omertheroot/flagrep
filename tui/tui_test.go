package tui

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/omertheroot/flagrep/search"
)

func TestTUITerminalText(t *testing.T) {
	in := "café 'path' \\ \n\r\t\x00\x1b]52;\a\x7f\u009b\u202e\u2028\xff"
	want := `café 'path' \ \n\r\t\x00\x1b]52;\a\x7f\u009b\u202e\u2028\xff`
	if got := search.TerminalText(in); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTUIInput(t *testing.T) {
	for _, reader := range []func(io.Reader) io.Reader{iotest.OneByteReader, func(r io.Reader) io.Reader { return r }} {
		ui := New([]search.Match{{File: "one"}, {File: "É.*"}, {File: "three"}})
		ui.input = bufio.NewReader(reader(strings.NewReader("\x1b[B\x1b[6~\x1b[5~/é界\x7f.*\r/abc\x1b")))
		for _, want := range []int{1, 2, 0} {
			ui.handleInput()
			if ui.currentIndex != want {
				t.Fatalf("selection %d, want %d", ui.currentIndex, want)
			}
		}
		for ui.running {
			ui.handleInput()
		}
		if ui.err != nil || ui.searchMode || ui.searchQuery != "é.*" || len(ui.filteredIdx) != 1 || ui.filteredIdx[0] != 1 {
			t.Fatalf("bad filter after cancel: %q %v %v", ui.searchQuery, ui.filteredIdx, ui.err)
		}
		ui.clearFilter()
		if len(ui.filteredIdx) != 3 {
			t.Fatal("did not restore results")
		}
	}
}

func TestTUIPasteAndReadFailure(t *testing.T) {
	ui := New([]search.Match{{File: "ok"}})
	ui.input = bufio.NewReader(strings.NewReader("\x1b[200~qoe\x1b[201~/\x1b[200~ok\n\x1b[201~\r"))
	ui.handleInput()
	ui.handleInput()
	ui.handleInput()
	if !ui.running || ui.appliedQuery != "ok" {
		t.Fatal("paste executed a command or failed to filter")
	}
	ui.input = bufio.NewReader(strings.NewReader("\x1b[200~qoe"))
	ui.handleInput()
	if ui.running || ui.err != nil {
		t.Fatal("unterminated paste did not stop at EOF")
	}
	ui = New(nil)
	ui.input = bufio.NewReader(iotest.ErrReader(io.ErrUnexpectedEOF))
	ui.handleInput()
	if ui.running || !errors.Is(ui.err, io.ErrUnexpectedEOF) {
		t.Fatal("input error lost")
	}
}

func TestExpandStoredResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encoded")
	decoded := "flag{" + strings.Repeat("a", 64) + "_tail}\x1b[2J"
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString([]byte(decoded))), 0600); err != nil {
		t.Fatal(err)
	}
	s := search.NewSearcher([]string{path}, "flag{", false, true, false, 1, 1, 0, 10, false, false, nil, 0, nil, true)
	s.Strict = true
	if err := s.Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	matches := s.MatchCollector.Matches
	if len(matches) != 1 || matches[0].Context != decoded[:15] || matches[0].ExpandedContext() != decoded {
		t.Fatalf("%+v", matches)
	}
	ui := New(matches)
	ui.size = func() (int, int) { return 120, 24 }
	f := ui.frame()
	ui.results(f)
	if strings.Contains(f.out.String(), "_tail}") {
		t.Fatal("expanded text leaked into preview")
	}
	file, err := os.CreateTemp(t.TempDir(), "screen")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	old := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = old }()
	ui.input = bufio.NewReader(strings.NewReader("xq\rq"))
	ui.handleInput()
	ui.handleInput()
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if err != nil || strings.Count(string(data), `_tail}\x1b[2J`) != 2 || !ui.running {
		t.Fatalf("%v %q", err, data)
	}
}

func TestTUIFrame(t *testing.T) {
	bad := "\x1b]52;x\a\n\xffé"
	ui := New([]search.Match{{File: bad, Decoders: []string{bad}, Context: bad + strings.Repeat("x", 1<<20), Match: ""}})
	for _, w := range []int{1, 2, 3, 4, 8, 12, 16, 80, 65535} {
		for _, h := range []int{1, 2, 3, 4, 6, 24, 65535} {
			ui.size = func() (int, int) { return w, h }
			ui.statusMessage = bad
			f := ui.frame()
			ui.results(f)
			got := f.out.String()
			if strings.ContainsAny(got, "\a") || strings.Contains(got, "\x1b]") || !utf8.ValidString(got) || strings.Count(got, "\n") >= h || len(got) > 32<<10 {
				t.Fatalf("unsafe or unbounded frame at %dx%d", w, h)
			}
		}
	}
	for i := -1; i < 20; i++ {
		got := truncate("a界é🍊more", i)
		if len(got) > max(i, 0) || !utf8.ValidString(got) {
			t.Fatalf("truncate(%d) = %q", i, got)
		}
	}
}

func TestResponsiveResults(t *testing.T) {
	matches := make([]search.Match, 40)
	for i := range matches {
		matches[i] = search.Match{File: "subdir/example.txt", Match: "needle", Context: strings.Repeat("界", 50) + "needle here", Offset: i}
	}
	matches[30].Decoders = []string{"hex_without_spaces", "base64"}
	ui := New(matches)
	ui.noColor = true
	ui.currentIndex = 30
	for _, size := range [][2]int{{120, 24}, {80, 18}, {40, 10}, {115, 15}, {120, 32}} {
		ui.size = func() (int, int) { return size[0], size[1] }
		f := ui.frame()
		ui.results(f)
		out := f.out.String()
		if !strings.Contains(out, "needle") || strings.Contains(out, "38;5;") || ui.currentIndex < ui.top || ui.currentIndex >= ui.top+ui.pageSize {
			t.Fatalf("invalid layout at %v: %q", size, out)
		}
		if strings.Contains(out, "SELECTION") != (size[0] >= 108 && size[1] >= 16) {
			t.Fatalf("unexpected inspector at %v", size)
		}
	}
	ui.searchQuery = "BASE64"
	ui.applyFilter()
	if len(ui.filteredIdx) != 1 || ui.filteredIdx[0] != 30 {
		t.Fatal("decoder filter missed result")
	}
	ui.clearFilter()
	if ui.currentIndex != 30 {
		t.Fatal("clearing filter lost selection")
	}
}

func TestWidthAndDetailRows(t *testing.T) {
	for input, width := range map[string]int{"a界": 3, "e\u0301": 1, "🙂!": 3} {
		if cells(input) != width {
			t.Errorf("width of %q", input)
		}
		for i := 0; i < 8; i++ {
			got := preview(input, i)
			if !utf8.ValidString(got) || cells(got) > i {
				t.Errorf("preview %q at width %d", got, i)
			}
		}
	}
	input := "ab界\n\x1b[2J\xffend"
	for _, want := range []string{"ab界", "\\x1b", "[2J", "\\xff", "end"} {
		line, n := textRow(input, 4)
		if n == 0 || search.TerminalText(line) != want {
			t.Fatalf("row %q, wanted %q", line, want)
		}
		input = input[n:]
	}
	if input != "" {
		t.Fatal(input)
	}
}

func TestTUIExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results")
	ui := New([]search.Match{{File: "skip"}, {File: "file\n", Decoders: []string{"\x1b", "two"}, Match: "x\x00", Context: strings.Repeat("a", 8191) + "界\r", Offset: 8}})
	ui.filteredIdx = []int{1}
	if err := ui.exportFile(path); err != nil {
		t.Fatal(err)
	}
	if err := ui.exportFile(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote results: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "File: file\\n\nDecoders: \\x1b -> two\nMatch: x\\x00\n") || !strings.HasSuffix(string(data), "界\\r\nOffset: 8\n\n") {
		t.Fatal("unsafe or incorrect export")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("public results file")
	}
}

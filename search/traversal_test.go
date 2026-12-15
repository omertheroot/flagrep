package search

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/omertheroot/flagrep/decoders"
)

func TestTraversal(t *testing.T) {
	s := NewSearcher(nil, "target", false, true, false, 1, math.MaxInt, math.MaxInt, math.MaxInt, false, false, nil, 0, nil, true)
	calls := 0
	next := func(input string) (string, error) {
		calls++
		return map[string]string{"start": "next", "next": "a target b", "a target b": "start"}[input], nil
	}
	s.Decoders = map[string]decoders.Func{"a": next, "b": next}
	if err := s.scan(strings.NewReader("start"), "file", []string{"a", "b"}, false, 0); err != nil {
		t.Fatal(err)
	}
	got := s.MatchCollector.Matches
	if calls != 6 || len(got) != 1 || got[0].Offset != 2 || got[0].Context != "a target b" || !slices.Equal(got[0].Decoders, []string{"a", "a"}) {
		t.Fatalf("%d calls; %+v", calls, got)
	}
	s.Depth = 1
	calls = 0
	if err := s.scan(strings.NewReader("start"), "file", []string{"a", "b"}, false, 0); err != nil || calls != 2 || len(s.MatchCollector.Matches) != 1 {
		t.Fatalf("depth: %v %d", err, calls)
	}
}

func TestTraversalLimits(t *testing.T) {
	s := NewSearcher(nil, "absent", false, true, false, 1, math.MaxInt, 0, 0, false, false, nil, 0, nil, false)
	s.Decoders = map[string]decoders.Func{"grow": func(in string) (string, error) { return in + "X", nil }}
	tr := traversal{s: s, names: []string{"grow"}, remaining: 10, steps: 100}
	if err := tr.search("a"); !errors.Is(err, errBudget) {
		t.Fatal(err)
	}
	if err := s.scan(iotest.ErrReader(io.ErrUnexpectedEOF), "f", nil, false, 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if err := s.scan(strings.NewReader(""), "f", nil, false, maxInput+1); err == nil {
		t.Fatal("oversized input")
	}
}

func TestRecursiveJSON(t *testing.T) {
	root := t.TempDir()
	for _, sub := range []string{"excluded", "nested"} {
		if err := os.Mkdir(filepath.Join(root, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 30 {
		if err := os.WriteFile(filepath.Join(root, []string{"", "nested", "excluded"}[i%3], fmt.Sprint(i)), []byte("yes"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Symlink(filepath.Join(root, "0"), filepath.Join(root, "link"))
	for _, recursive := range []bool{false, true} {
		s := NewSearcher([]string{root}, "yes", recursive, true, false, 8, 0, 0, 0, false, true, []string{"excluded"}, 0, nil, false)
		var out bytes.Buffer
		s.out = &out
		if err := s.Run(); err != nil {
			t.Fatal(err)
		}
		want := 10
		if recursive {
			want = 20
		}
		seen := map[string]bool{}
		for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
			var m Match
			if err := json.Unmarshal([]byte(line), &m); err != nil || m.Match != "yes" || seen[m.File] || strings.Contains(m.File, "excluded") {
				t.Fatalf("%q: %v", line, err)
			}
			seen[m.File] = true
		}
		if len(seen) != want {
			t.Fatalf("got %d files, want %d", len(seen), want)
		}
	}
}

func TestSearchOutput(t *testing.T) {
	s := NewSearcher(nil, "match", false, true, false, 1, 0, 10, 10, false, false, nil, 0, nil, false)
	var out bytes.Buffer
	s.out = &out
	s.color = false
	tr := traversal{s: s, path: "a\x1b\n"}
	if err := tr.emit("\x1bmatch\r\n", nil); err != nil || strings.Contains(out.String(), "\x1b") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("%q: %v", out.String(), err)
	}
	s.out = shortWriter{}
	if err := tr.emit("match", nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestKeyedSearch(t *testing.T) {
	for _, tc := range []struct{ input, decoder string }{{"Khoor", "caesar"}, {"\x1d099:", "xor_bruteforce"}} {
		for _, pattern := range []string{"Hello", "(?i)hell[o]"} {
			s := NewSearcher(nil, pattern, false, true, true, 1, 1, 0, 0, false, false, nil, 0, nil, true)
			if err := s.scan(strings.NewReader(tc.input), "file", []string{tc.decoder}, false, 0); err != nil {
				t.Fatal(err)
			}
			if got := s.MatchCollector.Matches; len(got) != 1 || !strings.EqualFold(got[0].Match, "Hello") {
				t.Fatalf("%q %s: %+v", pattern, tc.decoder, got)
			}
		}
	}
}

func TestStdinDistinctResults(t *testing.T) {
	s := NewSearcher(nil, `Hello|World`, false, true, true, 1, 1, 0, 0, false, false, nil, 0, nil, true)
	if err := s.scan(strings.NewReader("SGVsbG8=\nV29ybGQ\n"), "(stdin)", []string{"base64"}, true, 0); err != nil {
		t.Fatal(err)
	}
	if got := s.MatchCollector.Matches; len(got) != 2 || got[0].Match != "Hello" || got[1].Match != "World" {
		t.Fatalf("%+v", got)
	}
}

func TestDistinctMatchesAcrossStates(t *testing.T) {
	for _, stdin := range []bool{false, true} {
		for _, context := range []int{0, 100} {
			s := NewSearcher(nil, "flag{", false, true, false, 1, 2, context, context, false, false, nil, 0, nil, true)
			const input = "flag{one}\nflag{one}\nZmxhZ3t0d299\n666c61677b74687265657d\n"
			if err := s.scan(strings.NewReader(input), "file", []string{"base64", "hex_without_spaces"}, stdin, 0); err != nil {
				t.Fatal(err)
			}
			got := s.MatchCollector.Matches
			if len(got) != 4 || got[0].Offset != 0 || got[1].Offset != 10 || !slices.Equal(got[2].Decoders, []string{"base64"}) || !slices.Equal(got[3].Decoders, []string{"hex_without_spaces"}) {
				t.Fatalf("stdin=%v context=%d: %+v", stdin, context, got)
			}
		}
	}
}

func TestDecodedRepeatedOccurrence(t *testing.T) {
	s := NewSearcher(nil, "Hello", false, true, false, 1, 1, 0, 0, false, false, nil, 0, nil, true)
	if err := s.scan(strings.NewReader("Hello\nSGVsbG8=\n"), "file", []string{"base64"}, false, 0); err != nil {
		t.Fatal(err)
	}
	got := s.MatchCollector.Matches
	if len(got) != 2 || got[0].Offset != 0 || got[1].Offset != 6 {
		t.Fatalf("%+v", got)
	}
}

func TestFoldedKeys(t *testing.T) {
	for _, tc := range []struct{ pattern, plain, rotated string }{{"hello", "hELLo", "kHOOr"}, {"keys", "Keyſ", "Khbſ"}, {"sK", "ſK", "ſK"}, {"éZ!", "Éz!", "Éc!"}} {
		s := NewSearcher(nil, tc.pattern, false, false, false, 1, 1, 0, 0, false, false, nil, 0, nil, true)
		masked := []byte(tc.plain)
		for i := range masked {
			masked[i] ^= 0xa3
		}
		for name, input := range map[string]string{"caesar": tc.rotated, "xor_bruteforce": string(masked)} {
			got, err := s.Decoders[name](input)
			if err != nil || !strings.EqualFold(got, tc.pattern) {
				t.Errorf("%s %q: %q %v", name, tc.pattern, got, err)
			}
		}
	}
}

func BenchmarkFoldedSearch(b *testing.B) {
	s := NewSearcher(nil, "qzxyzz", false, false, false, 1, 2, 10, 30, false, false, nil, 0, nil, false)
	input := strings.Repeat("a little text 123 \n", 5000)
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	for b.Loop() {
		for _, name := range []string{"caesar", "xor_bruteforce"} {
			s.Decoders[name](input)
		}
	}
}

func BenchmarkSearch(b *testing.B) {
	s := NewSearcher(nil, "missing", false, true, false, 1, 2, 10, 30, false, false, nil, 0, nil, false)
	input := "[SGVsbG8=] 48656c6c6f"
	b.ReportAllocs()
	for b.Loop() {
		if err := s.scan(strings.NewReader(input), "file", []string{"base64", "hex_without_spaces", "reverse", "rot13"}, false, int64(len(input))); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDedupBeforeLimit(t *testing.T) {
	for _, stdin := range []bool{false, true} {
		for _, tc := range []struct {
			input, pattern string
			want           []string
		}{
			{"flag{one} SGVsbG8=", `flag\{[^}]+\}`, []string{"flag{one}"}},
			{"SGVsbG8= flag{one} SGVsbG8=", `flag\{[^}]+\}`, []string{"flag{one}"}},
			{"SGVsbG8=\n48656c6c6f\n", "Hello", []string{"Hello", "Hello"}},
			{"SGVsbG8= 48656c6c6f", "Hello", []string{"Hello", "Hello"}},
			{"SGVsbG8= Hello", "Hello", []string{"Hello", "Hello"}},
			{"flag{plain0}\nflag{plain1}\nflag{plain2}\nflag{plain3}\nflag{plain4}\nflag{plain5}\nZmxhZ3tlbmNvZGVkfQ==", `flag\{[a-z0-9]+\}`, []string{"flag{plain0}", "flag{plain1}", "flag{plain2}", "flag{plain3}", "flag{plain4}", "flag{encoded}"}},
		} {
			s := NewSearcher(nil, tc.pattern, false, true, true, 1, 1, 0, 0, false, false, nil, 0, nil, true)
			if err := s.scan(strings.NewReader(tc.input), "input", []string{"base64", "hex_without_spaces"}, stdin, 0); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, m := range s.MatchCollector.Matches {
				got = append(got, m.Match)
			}
			if tc.input == "SGVsbG8= Hello" && len(got) == 2 && s.MatchCollector.Matches[1].Offset != 0 {
				t.Errorf("wrong decoded occurrence: %+v", s.MatchCollector.Matches[1])
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("stdin=%t %q: %q, want %q", stdin, tc.input, got, tc.want)
			}
		}
	}
}

func FuzzMatchIteration(f *testing.F) {
	for _, pattern := range []string{`^|$`, `\b`, `\B`, `\A|.`, `a*`, `.*?`, `a|é`, `\Qabc`, `(?:^a|b)+`, `[^ ]+`} {
		f.Add(pattern, "aé abc\na a\xffabc")
	}
	f.Fuzz(func(t *testing.T, pattern, input string) {
		if len(input) > 4096 || len(pattern) > 128 {
			return
		}
		s := NewSearcher(nil, pattern, false, true, true, 1, 0, 0, 0, false, false, nil, 0, nil, false)
		if s.Regexp == nil {
			return
		}
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		want := s.Regexp.FindAllStringIndex(input, -1)
		i := 0
		err := s.eachMatch(input, func(a, b int) error {
			if i >= len(want) || a != want[i][0] || b != want[i][1] {
				t.Fatalf("match %d: %d:%d, expected %v", i, a, b, want)
			}
			i++
			return nil
		})
		if err != nil || i != len(want) {
			t.Fatalf("got %d matches, want %d: %v", i, len(want), err)
		}
	})
}

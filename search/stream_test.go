package search

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestStreamJSON(t *testing.T) {
	pad := strings.Repeat("x", streamBufferSize-2)
	long := strings.Repeat("p", streamBufferSize+1) + "!"
	for _, tc := range []struct {
		name, pattern, input string
		before, after        int
		expand, tiny         bool
	}{
		{"cross buffer", "a.b", pad + "a.b" + pad + "a.b", 9, 11, false, false},
		{"pending context", "hit", pad[:len(pad)-4] + "hit123456789", 4, 8, false, false},
		{"nonoverlap", "aaa", pad + "aaaaaaa", 0, 0, false, false},
		{"short reads", "a.b", "a.bA.baxb界a.ba.b", 3, 5, false, true},
		{"expanded", "hit", pad + "hit" + pad, 300, 1, true, false},
		{"large window", long, pad + pad + long + pad, len(pad), len(pad), false, false},
		{"empty", "hit", "", 1, 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			s := &Searcher{Pattern: tc.pattern, CaseSensitive: true, ContextBefore: tc.before, ContextAfter: tc.after, Expand: tc.expand, JsonOutput: true, out: &out}
			tr := traversal{s: s, path: "input"}
			var r io.Reader = strings.NewReader(tc.input)
			if tc.tiny {
				r = iotest.OneByteReader(r)
			}
			if err := tr.stream(iotest.DataErrReader(r)); err != nil {
				t.Fatal(err)
			}
			before, after := tc.before, tc.after
			if tc.expand {
				before, after = max(before, 256), max(after, 256)
			}
			dec := json.NewDecoder(&out)
			for pos := 0; ; {
				i := strings.Index(tc.input[pos:], tc.pattern)
				if i < 0 {
					break
				}
				a := pos + i
				pos = a + len(tc.pattern)
				want := tc.input[max(0, a-before):min(len(tc.input), pos+after)]
				var m Match
				if err := dec.Decode(&m); err != nil {
					t.Fatalf("offset %d: %v", a, err)
				}
				if m.Offset != a || m.Match != tc.pattern || m.Context != want || m.Decoders == nil || len(m.Decoders) != 0 {
					t.Fatalf("got offset %d, match %.20q, context length %d, chain %#v; want offset %d, context length %d, empty chain", m.Offset, m.Match, len(m.Context), m.Decoders, a, len(want))
				}
			}
			if err := dec.Decode(new(Match)); err != io.EOF {
				t.Fatalf("unexpected trailing result: %v", err)
			}
		})
	}
}

type streamErrorWriter struct{ err error }

func (w streamErrorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestStreamErrors(t *testing.T) {
	s := &Searcher{Pattern: "hit", CaseSensitive: true, JsonOutput: true, out: io.Discard}
	tr := traversal{s: s}
	if err := tr.stream(iotest.ErrReader(io.ErrUnexpectedEOF)); err != io.ErrUnexpectedEOF {
		t.Fatalf("read error: %v", err)
	}
	stop := errors.New("stop writing")
	s.out = streamErrorWriter{stop}
	r := io.MultiReader(strings.NewReader("hit"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if err := tr.stream(r); !errors.Is(err, stop) {
		t.Fatalf("expected immediate output error, got %v", err)
	}
}

func BenchmarkStream(b *testing.B) {
	input := strings.Repeat("abcdefgh", 1<<20)
	s := &Searcher{Pattern: "missing", CaseSensitive: true, ContextBefore: 32, ContextAfter: 32, out: io.Discard}
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	for b.Loop() {
		tr := traversal{s: s}
		if err := tr.stream(strings.NewReader(input)); err != nil {
			b.Fatal(err)
		}
	}
}

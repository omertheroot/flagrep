package search

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

func (s *Searcher) style(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s *Searcher) matchHeader(path string, chain []string, offset int) string {
	location := s.style("1;36", TerminalText(path))
	if offset >= 0 {
		location += s.style("36", ":"+strconv.Itoa(offset))
	}
	label := "plain"
	if len(chain) > 0 {
		label = TerminalText(strings.Join(chain, " → "))
	}
	return location + "  " + s.style("35", "["+label+"]")
}

func (s *Searcher) printResult(path string, chain []string, content string, start, a, b, end, offset int) error {
	header := s.matchHeader(path, chain, offset)
	before, after := content[start:a], content[b:end]
	match := s.style("1;33", TerminalText(content[a:b]))
	if !s.Expand && !s.ExplicitContext {
		// Keep the default preview on the matching line. Explicit byte ranges
		// can still cross line boundaries without breaking one-record-per-line.
		before = before[strings.LastIndexAny(before, "\r\n")+1:]
		if i := strings.IndexAny(after, "\r\n"); i >= 0 {
			after = after[:i]
		}
	}
	left, right := "", ""
	if len(before) == a-start && start > 0 && start < a && !isLineBreak(content[start-1]) {
		left = "…"
	}
	if len(after) == end-b && end < len(content) && end > b && !isLineBreak(content[end]) {
		right = "…"
	}
	if !s.Expand {
		_, err := fmt.Fprintf(s.out, "%s  %s%s%s%s%s\n", header, left, TerminalText(before), match, TerminalText(after), right)
		return err
	}

	var out strings.Builder
	out.WriteString(header + "\n")
	gutter := s.style("2", "  │ ")
	for {
		line, rest, ok := strings.Cut(before, "\n")
		if !ok {
			break
		}
		out.WriteString(gutter + left + TerminalText(strings.TrimSuffix(line, "\r")) + "\n")
		before, left = rest, ""
	}
	out.WriteString(s.style("1;33", "  › ") + left + TerminalText(before) + match)
	for {
		line, rest, ok := strings.Cut(after, "\n")
		if !ok {
			break
		}
		out.WriteString(TerminalText(strings.TrimSuffix(line, "\r")))
		after = rest
		if after != "" {
			out.WriteString("\n" + gutter)
		}
	}
	out.WriteString(TerminalText(after) + right + "\n")
	_, err := io.WriteString(s.out, out.String())
	return err
}

func isLineBreak(b byte) bool { return b == '\n' || b == '\r' }

package search

import (
	"strings"
	"sync"
)

type Match struct {
	File                        string   `json:"file"`
	Decoders                    []string `json:"decoders"`
	Match                       string   `json:"match"`
	Context                     string   `json:"context"`
	Offset                      int      `json:"offset"`
	expanded                    string
	previewIndex, expandedIndex int
}

// ExpandedContext returns the decoded window retained for the detail view.
func (m Match) ExpandedContext() string {
	if m.expanded != "" {
		return m.expanded
	}
	return m.Context
}

// ContextIndex identifies this occurrence even when the preview contains
// several identical matches. The offset is relative to the selected window.
func (m Match) ContextIndex(expanded bool) int {
	if expanded && m.expanded != "" {
		return m.expandedIndex
	}
	if m.expanded == "" {
		return max(0, strings.Index(m.Context, m.Match))
	}
	return m.previewIndex
}

// Limit both slice overhead and owned data. Charge decoder slots even for
// empty names; otherwise a large []string bypasses a text-only budget.
const (
	maxCollectedMatches = 100_000
	maxCollectedBytes   = 64 << 20
	decoderSlotBytes    = 16
)

// MatchCollector supports concurrent Add calls. Read Matches after workers finish.
type MatchCollector struct {
	mu      sync.Mutex
	Matches []Match
	used    int
}

func NewMatchCollector() *MatchCollector {
	return &MatchCollector{Matches: make([]Match, 0)}
}

// Add rejects the entire record if it would exceed either limit.
func (mc *MatchCollector) Add(file string, decoders []string, match, context string, offset int) bool {
	return mc.addWindow(file, decoders, match, context, offset, 0, len(context), max(0, strings.Index(context, match)))
}

func (mc *MatchCollector) addWindow(file string, decoders []string, match, window string, offset, start, end, hit int) bool {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	left := maxCollectedBytes - mc.used
	if len(mc.Matches) >= maxCollectedMatches || len(decoders) > left/decoderSlotBytes {
		return false
	}
	left -= len(decoders) * decoderSlotBytes
	for _, field := range [...]string{file, match, window} {
		if len(field) > left {
			return false
		}
		left -= len(field)
	}
	for _, name := range decoders {
		if len(name) > left {
			return false
		}
		left -= len(name)
	}
	// Substrings may refer to a whole file or decoder output.
	var names []string
	if len(decoders) != 0 {
		names = make([]string, len(decoders))
		for i, name := range decoders {
			names[i] = strings.Clone(name)
		}
	}
	// The preview shares the owned window, never the original decoded file.
	window = strings.Clone(window)
	mc.Matches = append(mc.Matches, Match{
		File: strings.Clone(file), Decoders: names, Match: strings.Clone(match),
		Context: window[start:end], Offset: offset, expanded: window,
		previewIndex: hit - start, expandedIndex: hit,
	})
	mc.used = maxCollectedBytes - left
	return true
}

package search

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// StringsResult contains extracted strings from a file
type StringsResult struct {
	File    string
	Strings []ExtractedString
}

// ExtractedString represents a single extracted string with metadata
type ExtractedString struct {
	Value  string
	Offset int
	Length int
}

// ExtractStrings extracts printable ASCII strings from binary data
// minLen is the minimum string length to extract (default: 4)
func ExtractStrings(data []byte, minLen int) []ExtractedString {
	if minLen < 1 {
		minLen = 4
	}

	var results []ExtractedString
	for i := 0; i < len(data); {
		start := i
		for i < len(data) && ((data[i] >= 32 && data[i] <= 126) || data[i] == '\t') {
			i++
		}
		if i-start >= minLen {
			results = append(results, ExtractedString{Value: string(data[start:i]), Offset: start, Length: i - start})
		}
		if i < len(data) {
			i++
		}
	}

	return results
}

// ExtractUnicodeStrings extracts UTF-16 LE strings (common in Windows binaries)
func ExtractUnicodeStrings(data []byte, minLen int) []ExtractedString {
	if minLen < 1 {
		minLen = 4
	}

	var results []ExtractedString
	for i := 0; i < len(data)-1; {
		start := i
		for i < len(data)-1 && data[i+1] == 0 && data[i] >= 32 && data[i] <= 126 {
			i += 2
		}
		if n := (i - start) / 2; n >= minLen {
			var text strings.Builder
			text.Grow(n)
			for j := start; j < i; j += 2 {
				text.WriteByte(data[j])
			}
			results = append(results, ExtractedString{Value: text.String(), Offset: start, Length: n})
		}
		if i < len(data) {
			i++
		}
	}

	return results
}

// FileHashes contains hash values for a file
type FileHashes struct {
	MD5    string
	SHA256 string
}

// CalculateHashes computes MD5 and SHA256 hashes for a file
func CalculateHashes(path string) (*FileHashes, error) {
	// Opening a FIFO can block before we can inspect the descriptor.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %q", path)
	}
	file, err := os.OpenFile(path, readFlags, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	md5Hash := md5.New()
	sha256Hash := sha256.New()
	writer := io.MultiWriter(md5Hash, sha256Hash)

	if _, err := io.Copy(writer, file); err != nil {
		return nil, err
	}

	return &FileHashes{
		MD5:    hex.EncodeToString(md5Hash.Sum(nil)),
		SHA256: hex.EncodeToString(sha256Hash.Sum(nil)),
	}, nil
}

// CalculateHashesFromBytes computes hashes from byte slice
func CalculateHashesFromBytes(data []byte) *FileHashes {
	md5Sum := md5.Sum(data)
	sha256Sum := sha256.Sum256(data)
	return &FileHashes{
		MD5:    hex.EncodeToString(md5Sum[:]),
		SHA256: hex.EncodeToString(sha256Sum[:]),
	}
}

// EntropyChunk represents entropy for a portion of data
type EntropyChunk struct {
	Offset  int
	Size    int
	Entropy float64
}

// CalculateEntropyHeatmap calculates entropy for chunks of data
func CalculateEntropyHeatmap(data []byte, chunkSize int) []EntropyChunk {
	if chunkSize < 1 {
		chunkSize = 256
	}

	var chunks []EntropyChunk
	for offset := 0; offset < len(data); {
		end := offset + min(chunkSize, len(data)-offset)

		chunk := data[offset:end]
		entropy := CalculateEntropy(chunk)

		chunks = append(chunks, EntropyChunk{
			Offset:  offset,
			Size:    len(chunk),
			Entropy: entropy,
		})
		offset = end
	}

	return chunks
}

// FindHighEntropyRegions finds contiguous regions with entropy above threshold
func FindHighEntropyRegions(data []byte, threshold float64, chunkSize int) []EntropyChunk {
	heatmap := CalculateEntropyHeatmap(data, chunkSize)
	var regions []EntropyChunk

	for _, chunk := range heatmap {
		if chunk.Entropy >= threshold {
			regions = append(regions, chunk)
		}
	}

	return regions
}

// RenderEntropyHeatmap creates an ASCII visualization of entropy
func RenderEntropyHeatmap(data []byte, width int) string {
	if width < 10 || width > 65535 {
		width = 80
	}

	chunkSize := len(data) / width
	if chunkSize < 1 {
		chunkSize = 1
	}

	heatmap := CalculateEntropyHeatmap(data, chunkSize)
	var result strings.Builder

	result.WriteString("Entropy Heatmap (█=high, ░=low):\n")
	result.WriteString("0")
	result.WriteString(strings.Repeat(" ", width-6))
	result.WriteString(fmt.Sprintf("%d\n", len(data)))

	for _, chunk := range heatmap {
		// Map entropy 0-8 to characters
		level := int(chunk.Entropy)
		chars := []rune{'░', '▒', '▓', '█'}
		idx := level / 2
		if idx > 3 {
			idx = 3
		}
		result.WriteRune(chars[idx])
	}
	result.WriteString("\n")

	return result.String()
}

// YaraRule represents a simple pattern matching rule
type YaraRule struct {
	Name        string
	Description string
	Strings     []YaraString
	Condition   string // "any", "all", or number
}

// YaraString is a pattern to match
type YaraString struct {
	ID       string
	Pattern  string
	IsRegex  bool
	IsHex    bool
	NoCase   bool
	compiled *regexp.Regexp
}

// YaraMatch represents a rule match
type YaraMatch struct {
	Rule    string
	File    string
	Matches map[string][]int // String ID -> offsets
}

func requiredMatches(rule *YaraRule) int {
	if rule == nil || len(rule.Strings) == 0 {
		return 0
	}
	switch rule.Condition {
	case "any":
		return 1
	case "all":
		return len(rule.Strings)
	}
	n, err := strconv.Atoi(rule.Condition)
	if err != nil || n < 1 || n > len(rule.Strings) {
		return 0
	}
	return n
}

// CompileYaraRule compiles pattern strings
func CompileYaraRule(rule *YaraRule) error {
	if requiredMatches(rule) == 0 {
		return fmt.Errorf("invalid rule condition or missing patterns")
	}
	for i := range rule.Strings {
		s := &rule.Strings[i]
		s.compiled = nil
		if s.Pattern == "" || (s.IsRegex && s.IsHex) {
			return fmt.Errorf("invalid pattern %q", s.ID)
		}
		if s.IsHex {
			b, err := hex.DecodeString(strings.ReplaceAll(s.Pattern, " ", ""))
			if err != nil || len(b) == 0 {
				return fmt.Errorf("invalid hex pattern %q", s.ID)
			}
		}
		if s.IsRegex {
			pattern := s.Pattern
			if s.NoCase {
				pattern = "(?i)" + pattern
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("invalid regex %s: %v", s.ID, err)
			}
			s.compiled = re
		}
	}
	return nil
}

// MatchYaraRule checks if data matches a rule
func MatchYaraRule(data []byte, rule *YaraRule) *YaraMatch {
	required := requiredMatches(rule)
	if required == 0 {
		return nil
	}
	content := string(data)
	matches := make(map[string][]int)

	for _, s := range rule.Strings {
		var offsets []int

		if s.Pattern == "" || (s.IsRegex && s.IsHex) {
			return nil
		}
		if s.IsRegex || (s.NoCase && !s.IsHex) {
			re := s.compiled
			if !s.IsRegex {
				// Folding the entire input can change byte offsets in binary data.
				re, _ = regexp.Compile("(?i)" + regexp.QuoteMeta(s.Pattern))
			}
			if re == nil {
				return nil
			}
			locs := re.FindAllStringIndex(content, -1)
			for _, loc := range locs {
				offsets = append(offsets, loc[0])
			}
		} else {
			searchPattern := s.Pattern
			if s.IsHex {
				decoded, err := hex.DecodeString(strings.ReplaceAll(s.Pattern, " ", ""))
				if err != nil || len(decoded) == 0 {
					return nil
				}
				searchPattern = string(decoded)
			}
			idx := 0
			for {
				pos := strings.Index(content[idx:], searchPattern)
				if pos == -1 {
					break
				}
				offsets = append(offsets, idx+pos)
				idx += pos + len(searchPattern)
			}
		}

		if len(offsets) > 0 {
			matches[s.ID] = offsets
		}
	}

	if len(matches) < required {
		return nil
	}

	return &YaraMatch{
		Rule:    rule.Name,
		Matches: matches,
	}
}

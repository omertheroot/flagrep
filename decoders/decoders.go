package decoders

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

type Func func(string) (string, error)

func printableASCII(b byte) bool {
	return b >= 32 && b <= 126 || b == '\n' || b == '\r' || b == '\t'
}

func isPrintableBytes(data []byte) bool {
	printable := 0
	for _, b := range data {
		if printableASCII(b) {
			printable++
		}
	}
	return len(data) != 0 && float64(printable)/float64(len(data)) >= 0.7
}

func Default() map[string]Func {
	return map[string]Func{
		"reverse":            reverseDecoder,
		"space_removal":      spaceRemovalDecoder,
		"base64":             base64Decoder,
		"base64_url":         base64URLDecoder,
		"base32":             base32Decoder,
		"hex_with_spaces":    hexWithSpacesDecoder,
		"hex_without_spaces": hexWithoutSpacesDecoder,
		"hex_with_prefix":    hexWithPrefixDecoder,
		"rot13":              rot13Decoder,
		"rot47":              rot47Decoder,
		"binary":             binaryDecoder,
		"octal":              octalDecoder,
		"url":                urlDecoder,
		"html":               htmlEntityDecoder,
		"xor_bruteforce":     xorBruteForceDecoder,
		"atbash":             atbashDecoder,
		"morse":              morseDecoder,
		"unicode_escape":     unicodeEscapeDecoder,
		"base85":             base85Decoder,
		"caesar":             caesarBruteForceDecoder,
	}
}

func ForSearch(re *regexp.Regexp, pattern string, foldLiteral bool) map[string]Func {
	all := Default()
	if re == nil {
		return all
	}
	prefix, _ := re.LiteralPrefix()
	if foldLiteral {
		prefix = foldedFragment(pattern)
	}
	all["caesar"] = keyedDecoder(re, prefix, foldLiteral, false)
	all["xor_bruteforce"] = keyedDecoder(re, prefix, foldLiteral, true)
	return all
}

func reverseDecoder(input string) (string, error) {
	var out strings.Builder
	out.Grow(len(input))
	// Invalid bytes delimit valid runs so reversal cannot join them into new runes.
	start := 0
	for i, r := range input {
		if r == utf8.RuneError {
			if _, n := utf8.DecodeRuneInString(input[i:]); n == 1 {
				writeReversed(&out, input[start:i])
				out.WriteByte(input[i])
				start = i + 1
			}
		}
	}
	writeReversed(&out, input[start:])
	return out.String(), nil
}

func writeReversed(out *strings.Builder, s string) {
	for len(s) > 0 {
		i := len(s) - 1
		for !utf8.RuneStart(s[i]) {
			i--
		}
		out.WriteString(s[i:])
		s = s[:i]
	}
}

func spaceRemovalDecoder(input string) (string, error) {
	return strings.ReplaceAll(input, " ", ""), nil
}

var (
	base64Pattern    = regexp.MustCompile(`[A-Za-z0-9+/]{6,}[A-Za-z0-9+/=]*`)
	base64URLPattern = regexp.MustCompile(`[A-Za-z0-9_-]{6,}[A-Za-z0-9_=-]*`)
	base32Pattern    = regexp.MustCompile(`[a-zA-Z2-7]{4,}[a-zA-Z2-7=]*`)
	hexSpacesPattern = regexp.MustCompile(`\b[[:xdigit:]]{2}(?:\s+[[:xdigit:]]{2})+\b`)
	hexPattern       = regexp.MustCompile(`\b[[:xdigit:]]{6,}\b`)
	hexPrefixPattern = regexp.MustCompile(`\b0x[[:xdigit:]]{2}(?:\s+0x[[:xdigit:]]{2})*\b`)
	binaryPattern    = regexp.MustCompile(`[0-9]{16,}`)
	octalPattern     = regexp.MustCompile(`\b[0-9]+(?:\s+[0-9]+)+\b`)
	strict64         = base64.StdEncoding.Strict()
	strictRaw64      = base64.RawStdEncoding.Strict()
	strictURL64      = base64.URLEncoding.Strict()
	strictRawURL64   = base64.RawURLEncoding.Strict()
)

// Scan forward without retaining a list of matches or rebuilding the entire
// input per replacement. A rejected candidate stays in the untouched span.
func decodeSegments(input string, pattern *regexp.Regexp, decode func(string) string) (string, bool) {
	var out strings.Builder
	last := 0
	for offset := 0; offset < len(input); {
		loc := pattern.FindStringIndex(input[offset:])
		if loc == nil {
			break
		}
		start, end := offset+loc[0], offset+loc[1]
		offset = end
		decoded := decode(input[start:end])
		if decoded == "" {
			continue
		}
		if last == 0 {
			out.Grow(len(input))
		}
		out.WriteString(input[last:start])
		out.WriteString(decoded)
		last = end
	}
	if last == 0 {
		return input, false
	}
	out.WriteString(input[last:])
	return out.String(), true
}

func stripEncodingSpace(s string) string {
	if !strings.ContainsAny(s, " \t\n\r\f") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r', '\f':
		default:
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func base64Decoder(input string) (string, error) {
	return decodeBase64(input, base64Pattern, strict64, strictRaw64)
}

func base64URLDecoder(input string) (string, error) {
	return decodeBase64(input, base64URLPattern, strictURL64, strictRawURL64)
}

func decodeBase64(input string, pattern *regexp.Regexp, padded, raw *base64.Encoding) (string, error) {
	decode := func(s string) string {
		enc := raw
		if strings.HasSuffix(s, "=") {
			enc = padded
		}
		if data, err := enc.DecodeString(s); err == nil && isPrintableBytes(data) {
			return string(data)
		}
		return ""
	}
	clean := stripEncodingSpace(input)
	if len(clean)%4 != 1 {
		if decoded := decode(clean); decoded != "" {
			return decoded, nil
		}
	}
	result, ok := decodeSegments(input, pattern, func(s string) string {
		if len(s) < 8 {
			return ""
		}
		return decode(s)
	})
	if !ok {
		return "", errors.New("no valid base64 decoded")
	}
	return result, nil
}

func decodeBase32Token(s string) string {
	if len(s)%8 != 0 {
		return ""
	}
	// The standard decoder may stop at padding and ignore trailing data.
	if i := strings.IndexByte(s, '='); i >= 0 && (len(s)-i > 6 || strings.Trim(s[i:], "=") != "") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return ""
		}
	}
	upper := strings.ToUpper(s)
	data, err := base32.StdEncoding.DecodeString(upper)
	if err != nil || !isPrintableBytes(data) {
		return ""
	}
	// Verify unused bits in the padded final quantum without re-encoding the input.
	if n := len(data) % 5; n != 0 {
		var tail [8]byte
		base32.StdEncoding.Encode(tail[:], data[len(data)-n:])
		if string(tail[:]) != upper[len(upper)-8:] {
			return ""
		}
	}
	return string(data)
}

func base32Decoder(input string) (string, error) {
	if decoded := decodeBase32Token(stripEncodingSpace(input)); decoded != "" {
		return decoded, nil
	}
	if result, ok := decodeSegments(input, base32Pattern, decodeBase32Token); ok {
		return result, nil
	}
	return "", errors.New("no valid base32 decoded")
}

func decodeHexBytes(s string) string {
	data, err := hex.DecodeString(stripEncodingSpace(s))
	if err != nil {
		return ""
	}
	return string(data)
}

func hexWithSpacesDecoder(input string) (string, error) {
	result, _ := decodeSegments(input, hexSpacesPattern, decodeHexBytes)
	return result, nil
}

func hexWithoutSpacesDecoder(input string) (string, error) {
	result, _ := decodeSegments(input, hexPattern, func(s string) string {
		data, err := hex.DecodeString(s)
		if err != nil {
			return ""
		}
		printable := 0
		for _, b := range data {
			if b >= 32 && b <= 126 {
				printable++
			}
		}
		if float64(printable)/float64(len(data)) > 0.8 {
			return string(data)
		}
		return ""
	})
	return result, nil
}

func hexWithPrefixDecoder(input string) (string, error) {
	result, _ := decodeSegments(input, hexPrefixPattern, func(s string) string {
		return decodeHexBytes(strings.ReplaceAll(s, "0x", ""))
	})
	return result, nil
}

func rotateByte(b, shift byte) byte {
	switch {
	case b >= 'a' && b <= 'z':
		return 'a' + (b-'a'+shift)%26
	case b >= 'A' && b <= 'Z':
		return 'A' + (b-'A'+shift)%26
	}
	return b
}

func rotateLetters(input string, shift byte) string {
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); i++ {
		out.WriteByte(rotateByte(input[i], shift))
	}
	return out.String()
}

func rot13Decoder(input string) (string, error) {
	return rotateLetters(input, 13), nil
}

func rot47Decoder(input string) (string, error) {
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); i++ {
		b := input[i]
		if b >= '!' && b <= '~' {
			b = 33 + (b+14)%94
		}
		out.WriteByte(b)
	}
	return out.String(), nil
}

func decodeBits(s string) string {
	if len(s)%8 != 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s) / 8)
	for len(s) > 0 {
		val, err := strconv.ParseUint(s[:8], 2, 8)
		if err != nil {
			return ""
		}
		out.WriteByte(byte(val))
		s = s[8:]
	}
	if !isPrintableBytes([]byte(out.String())) {
		return ""
	}
	return out.String()
}

func binaryDecoder(input string) (string, error) {
	if decoded := decodeBits(stripEncodingSpace(input)); decoded != "" {
		return decoded, nil
	}
	if result, ok := decodeSegments(input, binaryPattern, decodeBits); ok {
		return result, nil
	}
	return "", errors.New("no valid binary decoded")
}

func decodeOctalBytes(s string) string {
	var out strings.Builder
	for s != "" {
		i := strings.IndexFunc(s, unicode.IsSpace)
		if i < 0 {
			i = len(s)
		}
		if i > 3 {
			return ""
		}
		val, err := strconv.ParseUint(s[:i], 8, 8)
		if err != nil {
			return ""
		}
		out.WriteByte(byte(val))
		s = strings.TrimLeftFunc(s[i:], unicode.IsSpace)
	}
	if !isPrintableBytes([]byte(out.String())) {
		return ""
	}
	return out.String()
}

func octalDecoder(input string) (string, error) {
	if result, ok := decodeSegments(input, octalPattern, decodeOctalBytes); ok {
		return result, nil
	}
	if decoded := decodeOctalBytes(strings.TrimSpace(input)); decoded != "" {
		return decoded, nil
	}
	return "", errors.New("no valid octal decoded")
}

func urlDecoder(input string) (string, error) {
	return url.QueryUnescape(input)
}

func htmlEntityDecoder(input string) (string, error) {
	return html.UnescapeString(input), nil
}

func xorBruteForceDecoder(input string) (string, error) {
	if len(input) == 0 {
		return "", errors.New("empty input")
	}
	// Score keys in ascending order against byte frequencies, not 255 copies
	// of the input. Only materialize the first result with >=80% printable bytes.
	var counts [256]int
	for i := 0; i < len(input); i++ {
		counts[input[i]]++
	}
	for key := 1; key <= 255; key++ {
		bad := 0
		for b, count := range counts {
			if !printableASCII(byte(b ^ key)) {
				bad += count
				if bad > len(input)/5 {
					break
				}
			}
		}
		if bad <= len(input)/5 {
			var out strings.Builder
			out.Grow(len(input))
			for i := 0; i < len(input); i++ {
				out.WriteByte(input[i] ^ byte(key))
			}
			return out.String(), nil
		}
	}
	return "", errors.New("no valid XOR key found")
}

func atbashDecoder(input string) (string, error) {
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); i++ {
		b := input[i]
		if b >= 'a' && b <= 'z' {
			b = 'z' - (b - 'a')
		} else if b >= 'A' && b <= 'Z' {
			b = 'Z' - (b - 'A')
		}
		out.WriteByte(b)
	}
	return out.String(), nil
}

var morseToChar = map[string]rune{
	".-": 'A', "-...": 'B', "-.-.": 'C', "-..": 'D', ".": 'E',
	"..-.": 'F', "--.": 'G', "....": 'H', "..": 'I', ".---": 'J',
	"-.-": 'K', ".-..": 'L', "--": 'M', "-.": 'N', "---": 'O',
	".--.": 'P', "--.-": 'Q', ".-.": 'R', "...": 'S', "-": 'T',
	"..-": 'U', "...-": 'V', ".--": 'W', "-..-": 'X', "-.--": 'Y',
	"--..": 'Z', "-----": '0', ".----": '1', "..---": '2', "...--": '3',
	"....-": '4', ".....": '5', "-....": '6', "--...": '7', "---..": '8',
	"----.": '9', ".-.-.-": '.', "--..--": ',', "..--..": '?',
}

func morseDecoder(input string) (string, error) {
	var out strings.Builder
	gap := 0
	for len(input) > 0 {
		r, size := utf8.DecodeRuneInString(input)
		if r == '/' || unicode.IsSpace(r) {
			gap++
			if r == '/' {
				gap = 3
			}
			input = input[size:]
			continue
		}
		end := strings.IndexFunc(input, func(r rune) bool { return r == '/' || unicode.IsSpace(r) })
		if end < 0 {
			end = len(input)
		}
		if ch, ok := morseToChar[input[:end]]; ok {
			if gap >= 3 && out.Len() > 0 {
				out.WriteByte(' ')
			}
			out.WriteRune(ch)
		}
		gap = 0
		input = input[end:]
	}
	if out.Len() == 0 {
		return "", errors.New("no morse code found")
	}
	return out.String(), nil
}

func escapeRune(s string) (rune, int) {
	if len(s) < 4 || s[0] != '\\' {
		return 0, 0
	}
	n := 4
	if s[1] == 'u' && len(s) >= 6 {
		n = 6
	} else if s[1] != 'x' {
		return 0, 0
	}
	v, err := strconv.ParseUint(s[2:n], 16, 16)
	if err != nil {
		return 0, 0
	}
	return rune(v), n
}

func unicodeEscapeDecoder(input string) (string, error) {
	var out strings.Builder
	last := 0
	for i := 0; i < len(input); {
		r, n := escapeRune(input[i:])
		if utf16.IsSurrogate(r) {
			low, size := escapeRune(input[i+n:])
			r = utf16.DecodeRune(r, low)
			if r == utf8.RuneError {
				n = 0
			} else {
				n += size
			}
		}
		if n == 0 {
			i++
			continue
		}
		out.WriteString(input[last:i])
		out.WriteRune(r)
		i += n
		last = i
	}
	if last == 0 {
		return "", errors.New("no unicode escapes found")
	}
	out.WriteString(input[last:])
	return out.String(), nil
}

func base85Decoder(input string) (string, error) {
	s := strings.TrimSpace(input)
	if len(s) >= 4 && strings.HasPrefix(s, "<~") && strings.HasSuffix(s, "~>") {
		s = s[2 : len(s)-2]
	}
	// Each z contributes four nonprintable bytes; a five-digit group
	// can contribute at most four printable bytes.
	if strings.Count(s, "z") > len(s)/6 {
		return "", errors.New("nonprintable base85 data")
	}
	var out strings.Builder
	out.Grow(len(s) / 5 * 4)
	var value uint64
	digits, printable := 0, 0
	// The extra iteration flushes a partial final group.
	for i := 0; i <= len(s); i++ {
		count := 4
		if i == len(s) {
			if digits == 0 {
				break
			}
			if digits == 1 {
				return "", errors.New("incomplete base85 group")
			}
			count = digits - 1
			for ; digits < 5; digits++ {
				value = value*85 + 84
			}
		} else {
			c := s[i]
			switch {
			case c == ' ' || c == '\t' || c == '\r' || c == '\n':
				continue
			case c == 'z' && digits == 0:
				// A complete zero group, never part of a tuple.
			case c >= '!' && c <= 'u':
				value = value*85 + uint64(c-'!')
				digits++
				if digits < 5 {
					continue
				}
			default:
				return "", errors.New("invalid base85 character")
			}
		}
		if value > 0xffffffff {
			return "", errors.New("base85 group overflow")
		}
		for j := 0; j < count; j++ {
			b := byte(value >> (24 - 8*j))
			out.WriteByte(b)
			if printableASCII(b) {
				printable++
			}
		}
		value, digits = 0, 0
	}
	if out.Len() == 0 || printable < out.Len()-printable {
		return "", errors.New("empty or nonprintable base85 data")
	}
	return out.String(), nil
}

// Find a required ASCII fragment. K and S also fold to the Kelvin sign and
// long s, so neither is a safe byte filter for a Unicode-insensitive match.
func foldedFragment(pattern string) string {
	var best string
	start := 0
	for i := 0; i < len(pattern); i++ {
		b := pattern[i]
		if b >= utf8.RuneSelf || b|32 == 'k' || b|32 == 's' {
			start = i + 1
			continue
		}
		if i+1-start > len(best) {
			best = pattern[start : i+1]
		}
	}
	return best
}

// Prefer a key that matches the query without enqueuing hundreds of full-size
// candidates. If none matches directly, keep the original heuristic for BFS.
func keyedDecoder(re *regexp.Regexp, prefix string, fold, xor bool) Func {
	prefix = prefix[:min(len(prefix), 32)]
	last, fallback := 25, caesarBruteForceDecoder
	if xor {
		last, fallback = 255, xorBruteForceDecoder
	}
	return func(input string) (string, error) {
		if len(input) < len(prefix) || len(input) == 0 {
			return fallback(input)
		}
		haystack := input
		if fold && prefix != "" {
			// Masking bit 5 after inversion accepts both cases. Punctuation can
			// collide too; the regexp always verifies surviving candidates.
			var masked strings.Builder
			masked.Grow(len(input))
			for i := 0; i < len(input); i++ {
				masked.WriteByte(input[i] | 32)
			}
			haystack = masked.String()
		}
		var needle [32]byte
		var buf []byte
		for k := 1; k <= last; k++ {
			if !xor && k == 13 {
				continue
			} // ROT13 has its own decoder.
			key := byte(k)
			if prefix != "" {
				// Search for the inverse-transformed prefix before copying the input.
				for i := 0; i < len(prefix); i++ {
					if xor {
						needle[i] = prefix[i] ^ key
					} else {
						needle[i] = rotateByte(prefix[i], 26-key)
					}
					if fold {
						needle[i] |= 32
					}
				}
				if !strings.Contains(haystack, string(needle[:len(prefix)])) {
					continue
				}
			}
			if buf == nil {
				buf = make([]byte, len(input))
			}
			if xor {
				for i := range buf {
					buf[i] = input[i] ^ key
				}
			} else {
				for i := range buf {
					buf[i] = rotateByte(input[i], key)
				}
			}
			if re.Match(buf) {
				return string(buf), nil
			}
		}
		return fallback(input)
	}
}

func caesarBruteForceDecoder(input string) (string, error) {
	// Func returns one candidate: the first nonzero shift.
	decoded := rotateLetters(input, 1)
	if decoded == input {
		return "", errors.New("no letters to rotate")
	}
	return decoded, nil
}

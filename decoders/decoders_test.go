package decoders

import (
	"encoding/ascii85"
	"encoding/base64"
	"strings"
	"testing"
)

func TestDecodersTable(t *testing.T) {
	decoders := Default()

	tests := []struct {
		name    string
		decoder string
		input   string
		want    string
		wantErr bool
	}{
		{"Reverse", "reverse", "olleH", "Hello", false},
		{"SpaceRemoval", "space_removal", "H e l l o", "Hello", false},
		{"Base64", "base64", "SGVsbG8=", "Hello", false},
		{"Base64URL", "base64_url", "SGVsbG8=", "Hello", false},
		{"Base32", "base32", "JBSWY3DP", "Hello", false},
		{"HexWithSpaces", "hex_with_spaces", "48 65 6c 6c 6f", "Hello", false},
		{"HexWithoutSpaces", "hex_without_spaces", "48656c6c6f", "Hello", false},
		{"HexWithPrefix", "hex_with_prefix", "0x48 0x65 0x6c 0x6c 0x6f", "Hello", false},
		{"Rot13", "rot13", "Uryyb", "Hello", false},
		{"Rot47", "rot47", "w6==@", "Hello", false},
		{"Binary", "binary", "01001000", "H", false},
		{"Octal", "octal", "110 145 154 154 157", "Hello", false},
		{"URL", "url", "%48%65%6c%6c%6f", "Hello", false},
		{"HTML", "html", "&lt;", "<", false},
		{"Atbash", "atbash", "Svool", "Hello", false},
		{"Morse", "morse", ".... . .-.. .-.. ---", "HELLO", false},
		{"Unicode", "unicode_escape", "\\u0048\\u0065\\u006c\\u006c\\u006f", "Hello", false},
		{"ReverseUnicode", "reverse", "a界🙂", "🙂界a", false},
		{"ReverseInvalid", "reverse", "ab\xffcd", "ba\xffdc", false},
		{"Base64Whitespace", "base64", "SGVs\r\nbG8=", "Hello", false},
		{"Base64Raw", "base64", "SGVsbG8", "Hello", false},
		{"Base64PaddedToken", "base64", "[SGVsbG8=]", "[Hello]", false},
		{"Base64Letters", "base64", "[YWJjZGVm]", "[abcdef]", false},
		{"URLAlphabet", "base64_url", "Pz8_JT4-", "???%>>", false},
		{"Base64Embedded", "base64", "[SGVsbG8h] (V29ybGQh)", "[Hello!] (World!)", false},
		{"Base32Embedded", "base32", "MiXeD: jbswy3dp,\t界 JBSWY3DP!", "MiXeD: Hello,\t界 Hello!", false},
		{"Base32Multiline", "base32", "jbsw\r\ny3dp", "Hello", false},
		{"HexWhitespace", "hex_with_spaces", "[48\t65\n6c]", "[Hel]", false},
		{"HexBoundary", "hex_with_prefix", "0x48\t0x69! 0x41 end", "Hi! A end", false},
		{"HexOdd", "hex_without_spaces", "4141414", "4141414", false},
		{"BinaryWhitespace", "binary", "01001000\t01101001", "Hi", false},
		{"BinaryEmbedded", "binary", "a:0100100001101001!", "a:Hi!", false},
		{"OctalSingle", "octal", "101", "A", false},
		{"OctalEmbedded", "octal", "A:110 151; B:101 102", "A:Hi; B:AB", false},
		{"MorseWords", "morse", " / ... --- ... / .-   -... / ", "SOS A B", false},
		{"SurrogatePair", "unicode_escape", `\uD83D\uDE00\x21`, "😀!", false},
		{"SinglePass", "unicode_escape", `\u005cx41`, `\x41`, false},
		{"MixedEscapes", "unicode_escape", `\ud800:\x41`, `\ud800:A`, false},
		{"Ascii85", "base85", "<~87cU RDZ~>", "Hello", false},
		{"Ascii85Zero", "base85", "87cURz", "Hell\x00\x00\x00\x00", false},
		{"XORFirst", "xor_bruteforce", "Idmmn", "Hello", false},
		{"XORThreshold", "xor_bruteforce", "Idmm\x01", "Hell\x00", false},
		{"CaesarFirst", "caesar", "Zz-\xff", "Aa-\xff", false},
		// Error cases
		{"Base64Padding", "base64", "SGVsbG8h===", "", true},
		{"Base64PadBits", "base64", "Zh==", "", true},
		{"Base32Padding", "base32", "JBSWY3DP=======", "", true},
		{"Base32PadBits", "base32", "MZ======", "", true},
		{"Base32Padded", "base32", "my======", "f", false},
		{"Base32Trailing", "base32", "JBSWY3DPEE======junk", "", true},
		{"Base64Trailing", "base64", "SGVsbG8hIQ==junk", "", true},
		{"BinaryTrailing", "binary", "01001000011010011", "", true},
		{"BinaryDigit", "binary", "01001000011010012", "", true},
		{"OctalOverflow", "octal", "501", "", true},
		{"OctalSign", "octal", "+41", "", true},
		{"OctalInvalidTail", "octal", "101 102 999", "", true},
		{"MorseEmpty", "morse", "   // ???", "", true},
		{"LoneLow", "unicode_escape", `\udc00`, "", true},
		{"LoneHigh", "unicode_escape", `\ud800`, "", true},
		{"Ascii85Overlap", "base85", "<~>", "", true},
		{"Ascii85Short", "base85", "87cURD", "", true},
		{"Ascii85BadZero", "base85", "87cURDzZ", "", true},
		{"Ascii85Overflow", "base85", "87cURuuuuu", "", true},
		{"XOREmpty", "xor_bruteforce", "", "", true},
		{"XORImpossible", "xor_bruteforce", "\x00\xff", "", true},
		{"CaesarNoLetters", "caesar", "123界", "", true},
		{"Base64 Invalid", "base64", "InvalidBase64!", "", true},
		{"Binary Invalid", "binary", "12345678", "", true},
		{"Octal Invalid", "octal", "999", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decoderFunc, ok := decoders[tt.decoder]
			if !ok {
				t.Fatalf("Decoder %s not found", tt.decoder)
			}
			got, err := decoderFunc(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("Decoder %s error = %v, wantErr %v", tt.decoder, err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("Decoder %s = %q, want %q", tt.decoder, got, tt.want)
			}
		})
	}
}

func FuzzReverse(f *testing.F) {
	f.Add("Hello")
	f.Add("World")
	f.Add("界\xff\x80\xc2🙂")
	f.Fuzz(func(t *testing.T, orig string) {
		rev, _ := reverseDecoder(orig)
		doubleRev, _ := reverseDecoder(rev)
		if orig != doubleRev {
			t.Errorf("Double reverse failed: %q -> %q -> %q", orig, rev, doubleRev)
		}
	})
}

func FuzzBase64(f *testing.F) {
	f.Add("SGVsbG8=")
	f.Add("VGhpcyBpcyBhIHRlc3Q=")
	f.Fuzz(func(t *testing.T, input string) {
		base64Decoder(input)
		if isPrintableBytes([]byte(input)) {
			encoded := base64.StdEncoding.EncodeToString([]byte(input))
			if got, err := base64Decoder(encoded); err != nil || got != input {
				t.Fatalf("round trip: %q, %v; want %q", got, err, input)
			}
		}
	})
}

func FuzzBase85(f *testing.F) {
	f.Add("<~>")
	f.Add("Hello")
	f.Add("ABCD\x00\x00\x00\x00")
	f.Fuzz(func(t *testing.T, input string) {
		base85Decoder(input)
		if !isPrintableBytes([]byte(input)) {
			return
		}
		buf := make([]byte, ascii85.MaxEncodedLen(len(input)))
		n := ascii85.Encode(buf, []byte(input))
		if got, err := base85Decoder(string(buf[:n])); err != nil || got != input {
			t.Fatalf("round trip: %q, %v; want %q", got, err, input)
		}
	})
}

func FuzzRot13(f *testing.F) {
	f.Add("\xffZ\x80")
	f.Add("Hello")
	f.Fuzz(func(t *testing.T, orig string) {
		rot, _ := rot13Decoder(orig)
		doubleRot, _ := rot13Decoder(rot)
		if orig != doubleRot {
			t.Errorf("Double ROT13 failed: %q -> %q -> %q", orig, rot, doubleRot)
		}
	})
}

func BenchmarkDecoders(b *testing.B) {
	decoders := Default()
	input := "SGVsbG8gV29ybGQh This is a benchmark string for decoders."

	for _, tc := range []struct {
		name, decoder, input string
		wantErr              bool
	}{
		{"Base64Mixed", "base64", input, false},
		{"Base64Reject", "base64", "SGVsbG8h===", true},
		{"Base64", "base64", base64.StdEncoding.EncodeToString([]byte(input)), false},
		{"Base64Embedded", "base64", strings.Repeat("[SGVsbG8h]", 1024), false},
		{"Rot13", "rot13", input, false},
		{"Reverse", "reverse", input, false},
		{"XORReject", "xor_bruteforce", strings.Repeat("\x00\xff", 32768), true},
		{"Ascii85", "base85", strings.Repeat("87cUR", 1024), false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			decode := decoders[tc.decoder]
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.input)))
			for i := 0; i < b.N; i++ {
				if _, err := decode(tc.input); (err != nil) != tc.wantErr {
					b.Fatalf("unexpected error status: %v", err)
				}
			}
		})
	}
}

func TestDecoders(t *testing.T) {
	decoders := Default()

	// Test Reverse
	rev, _ := decoders["reverse"]("hello")
	if rev != "olleh" {
		t.Errorf("Reverse decoder failed: expected olleh, got %s", rev)
	}

	// Test Base64
	b64, _ := decoders["base64"]("aGVsbG8=")
	if b64 != "hello" {
		t.Errorf("Base64 decoder failed: expected hello, got %s", b64)
	}

	// Test ROT13
	rot, _ := decoders["rot13"]("uryyb")
	if rot != "hello" {
		t.Errorf("ROT13 decoder failed: expected hello, got %s", rot)
	}

	// Test XOR brute-force
	// The decoder tries keys 1-255 and returns first result with ≥80% printable
	// Test with "This is a secret" XOR'd with 0x55 - longer text reduces false positives
	plaintext := "This is a secret message for testing XOR decoder"
	key := byte(0x55)
	xorBytes := make([]byte, len(plaintext))
	for i := 0; i < len(plaintext); i++ {
		xorBytes[i] = plaintext[i] ^ key
	}
	xorInput := string(xorBytes)
	xorResult, err := decoders["xor_bruteforce"](xorInput)
	if err != nil {
		t.Errorf("XOR decoder failed: %v", err)
	}
	// Verify the result is printable and matches expected output
	if xorResult != plaintext {
		// It's acceptable if a different key produces valid output, just verify it's printable
		printable := 0
		for _, r := range xorResult {
			if r >= 32 && r <= 126 {
				printable++
			}
		}
		ratio := float64(printable) / float64(len(xorResult))
		if ratio < 0.8 {
			t.Errorf("XOR decoder result not printable enough: %.2f ratio, got %q", ratio, xorResult)
		}
	}
}

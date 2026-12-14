package search

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestSearcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	const plain = "This is a secret message"
	text := plain
	for depth := 0; depth <= 2; depth++ {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		s := NewSearcher([]string{path}, "secret", false, true, false, 1, depth, 20, 20, false, false, nil, 0, nil, true)
		if err := s.Run(); err != nil {
			t.Fatal(err)
		}
		got := s.MatchCollector.Matches
		if len(got) == 0 || got[0].Context != plain || len(got[0].Decoders) != depth || got[0].Offset != 10 {
			t.Fatalf("depth %d: %+v", depth, got)
		}
		text = base64.StdEncoding.EncodeToString([]byte(text))
	}
}

func TestEntropyCalculation(t *testing.T) {
	// Low entropy - repeated characters
	lowEntropy := CalculateEntropyString("AAAAAAAAAAAAAAAA")
	if lowEntropy != 0 {
		t.Errorf("Expected entropy 0 for repeated chars, got %.2f", lowEntropy)
	}

	// Higher entropy - mixed text
	text := "Hello, World! This is a test message with some variety."
	textEntropy := CalculateEntropyString(text)
	if textEntropy < 3.0 || textEntropy > 5.0 {
		t.Errorf("Expected text entropy between 3.0-5.0, got %.2f", textEntropy)
	}

	// Empty input
	emptyEntropy := CalculateEntropyString("")
	if emptyEntropy != 0 {
		t.Errorf("Expected entropy 0 for empty string, got %.2f", emptyEntropy)
	}
}

func TestMagicBytesDetection(t *testing.T) {
	// Test ELF detection
	elfBytes := []byte{0x7F, 'E', 'L', 'F', 0x01, 0x02}
	if detected := DetectMagic(elfBytes); detected != "ELF" {
		t.Errorf("Expected ELF, got %s", detected)
	}

	// Test PNG detection
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	if detected := DetectMagic(pngBytes); detected != "PNG" {
		t.Errorf("Expected PNG, got %s", detected)
	}

	// Test unknown
	unknownBytes := []byte{0x00, 0x01, 0x02, 0x03}
	if detected := DetectMagic(unknownBytes); detected != "unknown" {
		t.Errorf("Expected unknown, got %s", detected)
	}

	// Test magic filter matching
	if !MatchesMagicFilter(elfBytes, []string{"ELF", "MZ"}) {
		t.Error("Expected ELF to match filter")
	}
	if MatchesMagicFilter(elfBytes, []string{"PNG", "PDF"}) {
		t.Error("Expected ELF to NOT match PNG/PDF filter")
	}
	if !MatchesMagicFilter(elfBytes, nil) {
		t.Error("Expected empty filter to match all")
	}
}

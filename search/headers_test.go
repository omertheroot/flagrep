package search

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestAuditELFBounds(t *testing.T) {
	b := make([]byte, 128)
	copy(b, "\x7fELF\x01\x02")
	b[19] = 3
	if h, err := ParseFileHeader(b[:52]); err != nil || h.Bits != 32 || h.Architecture != "x86" {
		t.Fatalf("ELF32: %+v %v", h, err)
	}
	b[4] = 2
	binary.BigEndian.PutUint64(b[40:], 64)
	b[61] = 1
	for _, size := range []byte{0, 63, 65} {
		b[59] = size
		if _, err := ParseELFHeader(b); err == nil {
			t.Errorf("accepted entry size %d", size)
		}
	}
	b[59] = 64
	if h, err := ParseELFHeader(b); err != nil || len(h.Sections) != 1 {
		t.Fatalf("ELF64: %+v %v", h, err)
	}
	binary.BigEndian.PutUint64(b[40:], ^uint64(0))
	if _, err := ParseELFHeader(b); err == nil {
		t.Fatal("accepted overflowing offset")
	}
}

func TestAuditPEBoundsAndDisplay(t *testing.T) {
	b := make([]byte, 128)
	copy(b, "MZ")
	b[60] = 64
	copy(b[64:], "PE\x00\x00\x64\x86\x01")
	copy(b[88:], "a\x1b[2J\n")
	for i := range b {
		if _, err := ParsePEHeader(b[:i]); err == nil {
			t.Fatalf("accepted %d bytes", i)
		}
	}
	h, err := ParseFileHeader(b)
	if err != nil || h.Bits != 64 || len(h.Sections) != 1 {
		t.Fatalf("PE: %+v %v", h, err)
	}
	if s := FormatHeader(h); strings.Contains(s, "\x1b") || !strings.Contains(s, `a\x1b[2J\n`) {
		t.Fatalf("unsafe display: %q", s)
	}
	b[84] = 1
	if _, err := ParsePEHeader(b); err == nil {
		t.Fatal("accepted truncated table")
	}
}

func TestAuditMachHeader(t *testing.T) {
	for _, tc := range []struct {
		magic, order string
		size, bits   int
	}{
		{"\xce\xfa\xed\xfe", "little", 28, 32}, {"\xfe\xed\xfa\xcf", "big", 32, 64},
	} {
		b := make([]byte, tc.size)
		copy(b, tc.magic)
		if _, err := ParseFileHeader(b[:tc.size-1]); err == nil {
			t.Fatal("accepted short Mach-O")
		}
		if h, err := ParseFileHeader(b); err != nil || h.Bits != tc.bits || h.Endianness != tc.order {
			t.Fatalf("Mach-O: %+v %v", h, err)
		}
	}
}

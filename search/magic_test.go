package search

import "testing"

func TestAuditMagic(t *testing.T) {
	for data, want := range map[string]string{
		"": "unknown", "RIFF": "unknown", "RIFF1234WAVE": "unknown", "RIFF1234WEB": "unknown",
		"RIFF1234WEBP": "WEBP", "\xce\xfa\xed\xfe": "MACH-O", "\xcf\xfa\xed\xfe": "MACH-O64",
		string(make([]byte, 257)) + "ustar": "TAR",
	} {
		if got := DetectMagic([]byte(data)); got != want {
			t.Errorf("%q: got %s, want %s", data, got, want)
		}
	}
	if MatchesMagicFilter([]byte("RIFF1234WAVE"), []string{"WEBP"}) || !MatchesMagicFilter(nil, nil) {
		t.Fatal("incorrect magic filter")
	}
}

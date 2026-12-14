package search

import "testing"

func TestAuditEntropy(t *testing.T) {
	uniform := make([]byte, 256)
	for i := range uniform {
		uniform[i] = byte(i)
	}
	for _, tc := range []struct {
		data []byte
		want float64
	}{
		{nil, 0}, {[]byte("aaaa"), 0}, {[]byte{0, 255, 0, 255}, 1}, {uniform, 8},
	} {
		if got := CalculateEntropy(tc.data); got != tc.want || CalculateEntropyString(string(tc.data)) != got || !IsHighEntropy(tc.data, tc.want) || IsHighEntropy(tc.data, tc.want+0.1) {
			t.Errorf("%d bytes: got %v, want %v", len(tc.data), got, tc.want)
		}
	}
}

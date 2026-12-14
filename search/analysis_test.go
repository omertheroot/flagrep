package search

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestStringOffsets(t *testing.T) {
	if got := ExtractStrings([]byte("x\x00a\tb\x00end"), 3); !reflect.DeepEqual(got, []ExtractedString{{"a\tb", 2, 3}, {"end", 6, 3}}) {
		t.Fatal(got)
	}
	if got := ExtractUnicodeStrings([]byte("\xffa\x00b\x00\xffc\x00d\x00"), 2); !reflect.DeepEqual(got, []ExtractedString{{"ab", 1, 2}, {"cd", 6, 2}}) {
		t.Fatal(got)
	}
}

func TestAuditInvalidRules(t *testing.T) {
	bad := []*YaraRule{nil, {Condition: "all"}}
	for _, condition := range []string{"", "none", "0", "-1", "1junk", "2"} {
		bad = append(bad, &YaraRule{Condition: condition, Strings: []YaraString{{Pattern: "x"}}})
	}
	for _, pattern := range []YaraString{{}, {IsHex: true, Pattern: "  "}, {IsHex: true, Pattern: "FF0"}, {IsRegex: true, Pattern: "["}} {
		bad = append(bad, &YaraRule{Condition: "any", Strings: []YaraString{pattern}})
	}
	for _, r := range bad {
		if CompileYaraRule(r) == nil || MatchYaraRule([]byte("x["), r) != nil {
			t.Errorf("accepted invalid rule %+v", r)
		}
	}
}

func TestAuditRuleOffsets(t *testing.T) {
	r := &YaraRule{Condition: "all", Strings: []YaraString{
		{ID: "a", Pattern: "a.", NoCase: true}, {ID: "b", IsHex: true, Pattern: "FF 41"},
		{ID: "c", IsRegex: true, Pattern: "a[.]", NoCase: true}, {ID: "d", Pattern: "."},
	}}
	if err := CompileYaraRule(r); err != nil {
		t.Fatal(err)
	}
	want := map[string][]int{"a": {1, 3}, "b": {0}, "c": {1, 3}, "d": {2, 4}}
	for _, r.Condition = range []string{"any", "all", "3"} {
		got := MatchYaraRule([]byte("\xffA.a."), r)
		if got == nil || !reflect.DeepEqual(got.Matches, want) {
			t.Fatalf("match: %+v", got)
		}
	}
}

func TestAuditHashAndHeatmap(t *testing.T) {
	dir := t.TempDir()
	if _, err := CalculateHashes(dir); err == nil {
		t.Fatal("hashed directory")
	}
	path := filepath.Join(dir, "input")
	data := []byte("abc")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := CalculateHashes(path)
	if err != nil || *got != *CalculateHashesFromBytes(data) {
		t.Fatalf("hash: %v, %v", got, err)
	}
	if s := RenderEntropyHeatmap(data, int(^uint(0)>>1)); len(s) > 500 || !strings.Contains(s, "░░░") {
		t.Fatal("unexpected heatmap")
	}
}

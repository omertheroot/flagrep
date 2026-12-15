package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/omertheroot/flagrep/decoders"
	"github.com/omertheroot/flagrep/search"
)

func cli(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	return cliInDir(t, t.TempDir(), input, args...)
}

func cliInDir(t *testing.T, dir, input string, args ...string) (int, string, string) {
	t.Helper()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	defer func() { os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr }()
	tmp := func() *os.File {
		f, err := os.CreateTemp(dir, "io")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	os.Stdin, os.Stdout, os.Stderr = tmp(), tmp(), tmp()
	if _, err := os.Stdin.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdin.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	status := run(args)
	read := func(f *os.File) string {
		if _, err := f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	return status, read(os.Stdout), read(os.Stderr)
}

func TestCLIJSON(t *testing.T) {
	for _, path := range [][]string{nil, {"-"}, {"-", "-"}} {
		args := append([]string{"-depth", "0", "-v", "-i", "-C", "2", "-A", "0", "-json", "needle"}, path...)
		status, out, diag := cli(t, "a\nbcdNEEDLEef\n", args...)
		var m search.Match
		if status != 0 || !strings.Contains(diag, "Searching") || json.Unmarshal([]byte(out), &m) != nil || m.File != "(stdin)" || m.Decoders == nil || m.Match != "NEEDLE" || m.Offset != 5 || m.Context != "cdNEEDLE" {
			t.Fatalf("%v: %d %q %q", path, status, out, diag)
		}
	}
	status, out, diag := cli(t, "[SGVsbG8=]\n", "-depth", "1", "-json", "-C", "0", "Hello")
	if status != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(out, `"decoders":["base64"]`) || !strings.Contains(out, `"context":"Hello"`) || diag != "" {
		t.Fatalf("%d %q %q", status, out, diag)
	}
}

func TestCLIExpand(t *testing.T) {
	flag := "flag{" + strings.Repeat("x", 90) + "_end}"
	decoded := "previous\n" + flag + "\nnext\x1b[2J"
	input := base64.StdEncoding.EncodeToString([]byte(decoded))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "(stdin):9  [base64]  flag{" + strings.Repeat("x", 30) + "…\n"},
		{[]string{"-expand"}, "(stdin):9  [base64]\n  │ previous\n  › " + flag + "\n  │ next\\x1b[2J\n"},
		{[]string{"-C", "0"}, "(stdin):9  [base64]  flag{\n"},
	} {
		args := append(tc.args, "-strict", "-depth", "1", "flag{")
		status, out, diag := cli(t, input, args...)
		if status != 0 || out != tc.want || diag != "" {
			t.Fatalf("%v: %d %q %q", args, status, out, diag)
		}
	}
}

func TestCLIExpandJSON(t *testing.T) {
	input := strings.Repeat("a", 400) + "needle" + strings.Repeat("b", 400)
	status, out, diag := cli(t, input, "-depth", "0", "-json", "-expand", "-B", "300", "needle")
	var m search.Match
	if status != 0 || diag != "" || json.Unmarshal([]byte(out), &m) != nil || m.Offset != 400 || m.Match != "needle" || m.Context != input[100:662] || strings.Contains(out, "expanded") {
		t.Fatalf("%d %q %q", status, out, diag)
	}
}

func TestCLILineAnchors(t *testing.T) {
	status, out, diag := cli(t, "abc\nhello\nxyz\n", "-depth", "0", "-e", "-json", "^hello$")
	var m search.Match
	if status != 0 || json.Unmarshal([]byte(out), &m) != nil || m.Offset != 4 || m.Match != "hello" {
		t.Fatalf("%d %q %q", status, out, diag)
	}
	status, out, diag = cli(t, "uryyb\n", "-depth", "1", "-json", "hello")
	if status != 0 || !strings.Contains(out, `"decoders":["rot13"]`) {
		t.Fatalf("%d %q %q", status, out, diag)
	}
}

func TestStrictCLI(t *testing.T) {
	const input = "flag{one}\nFLAG{two}\n&#102;&#108;&#97;&#103;&#123;html&#125;\nsynt{ebg13}\n5a6d78685a33743064323966624746355a584a7a66513d3d\n"
	status, out, diag := cli(t, input, "-strict", "-i", "-json", "-C", "0", "-e", `flag\{[a-z0-9_]+\}`)
	want := map[string]string{"flag{one}": "", "FLAG{two}": "", "flag{html}": "html", "flag{rot13}": "rot13", "flag{two_layers}": "hex_without_spaces,base64"}
	if status != 0 || diag != "" {
		t.Fatalf("status %d: %s", status, diag)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		var m search.Match
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		if chain, ok := want[m.Match]; !ok || strings.Join(m.Decoders, ",") != chain {
			t.Fatalf("unexpected or repeated result: %s", line)
		}
		delete(want, m.Match)
	}
	if len(want) != 0 {
		t.Fatalf("missing matches: %v", want)
	}
}

func TestStrictSkipsGuessedKeys(t *testing.T) {
	for _, input := range []string{"Khoor", "\x1d099:"} {
		if code, out, _ := cli(t, input, "-depth", "1", "Hello"); code != 0 || out == "" {
			t.Fatalf("missing regular match for %q", input)
		}
		if code, out, diag := cli(t, input, "-strict", "-depth", "1", "Hello"); code != 1 || out != "" || diag != "" {
			t.Fatalf("%q: %d %s %s", input, code, out, diag)
		}
	}
}

func TestCLIStatus(t *testing.T) {
	for _, args := range [][]string{nil, {"-workers", "0", "x"}, {"-workers", "99999", "x"}, {"-depth", "-1", "x"}, {"-e", "["}, {"-A", "-1", "x"}, {"-C", "-1", "x"}, {"-entropy-threshold", "NaN", "x"}, {"-json", "-tui", "x"}, {"x", "missing"}} {
		if status, out, diag := cli(t, "x", args...); status != 2 || out != "" || diag == "" {
			t.Errorf("%v: %d %q %q", args, status, out, diag)
		}
	}
	for _, args := range [][]string{{"-depth", "0", "none"}, {"-magic", "PNG", "x"}, {"-entropy-threshold", "1", "x"}} {
		if status, out, diag := cli(t, "x", args...); status != 1 || out != "" || diag != "" {
			t.Errorf("%v: %d %q %q", args, status, out, diag)
		}
	}
}

func TestProfileDoesNotTruncateInput(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("input", []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := search.OpenProfile("input", []string{"./input"}); err == nil {
		f.Close()
		t.Fatal("accepted input as profile")
	}
	if got, err := os.ReadFile("input"); err != nil || string(got) != "original" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestInitConfigCLI(t *testing.T) {
	code, out, diag := cli(t, "", "-init-config")
	path := filepath.Join(os.Getenv("HOME"), ".config", "flagrep", "config.json")
	if code != 0 || !strings.Contains(out, path) || diag != "" || search.FindConfigFile() != path {
		t.Fatalf("init: %d %q %q", code, out, diag)
	}
	if err := os.WriteFile(path, []byte(`{"depth":0,"strict":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-init-config", "."}); code != 0 {
		t.Fatalf("project config: exit %d", code)
	}
	data, err := os.ReadFile(".flagrep.json")
	if err != nil || !strings.Contains(string(data), `"strict": false`) {
		t.Fatalf("expected built-in defaults, got %s: %v", data, err)
	}
	if code := run([]string{"-init-config"}); code != 2 {
		t.Fatalf("existing config: exit %d", code)
	}
	cfg, err := search.LoadConfig()
	if err != nil || !cfg.Strict || cfg.Depth != 0 {
		t.Fatalf("user config was overwritten: %+v, %v", cfg, err)
	}
}

func configFile(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "custom config.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIConfigContext(t *testing.T) {
	path := configFile(t, `{"context":0,"depth":0,"json_output":true,"ignore_case":true}`)
	generated, err := search.InitConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-config", path, "needle"}, "NEEDLE"},
		{[]string{"-A", "1", "-config=" + path, "needle"}, "NEEDLEd"},
		{[]string{"-config", path, "-C", "2", "-B", "0", "needle"}, "NEEDLEde"},
		{[]string{"-config", generated, "-depth", "0", "-json", "NEEDLE"}, "abcNEEDLEdef"},
	} {
		code, out, diag := cli(t, "abcNEEDLEdef", tc.args...)
		var m search.Match
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &m) != nil || m.Context != tc.want {
			t.Errorf("%v: %d %q %q", tc.args, code, out, diag)
		}
	}
}

func TestCLICheckConfig(t *testing.T) {
	bad := configFile(t, `{"workers":0,"include":["["]}`)
	unknown := configFile(t, `{"typo":true}`)
	good := configFile(t, `{"context":-1,"max_matches":0}`)
	for _, args := range [][]string{
		{"-check-config"}, {"-check-config", good}, {"-config", good, "-check-config"},
		{"-workers", "1", "-include", "*.go, *.txt", "-check-config", bad},
	} {
		if code, out, diag := cli(t, "", args...); code != 0 || out == "" || diag != "" {
			t.Errorf("%v: %d %q %q", args, code, out, diag)
		}
	}
	for _, args := range [][]string{
		{"-check-config", bad}, {"-check-config", unknown}, {"-config", unknown, "x"},
		{"-config", "missing", "x"}, {"-check-config", good, good}, {"-config", good, "-check-config", good},
		{"-check-config", "-max-matches", "-1"}, {"-check-config", "-max-input-mib", "0"},
		{"-check-config", "-include", "*.txt,["}, {"-check-config", "-exclude", "["},
		{"-check-config", "-o", "-c"}, {"-check-config", "-c", "-l"},
	} {
		if code, out, diag := cli(t, "x", args...); code != 2 || out != "" || diag == "" {
			t.Errorf("%v: %d %q %q", args, code, out, diag)
		}
	}
}

func TestCLIConfigDiscovery(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".flagreprc"), []byte(`{"workers":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out, diag := cliInDir(t, dir, "", "-check-config"); code != 2 || out != "" || diag == "" {
		t.Fatalf("discovery: %d %q %q", code, out, diag)
	}
	path := configFile(t, `{"depth":0,"include":["["],"exclude":["["],"quiet":true}`)
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out, diag := cliInDir(t, dir, "", "-config", path, "-include", "*.txt,*.go", "-exclude=", "x", "sample.go"); code != 0 || diag != "" || out != "" {
		t.Fatalf("explicit config: %d %q %q", code, out, diag)
	}
}

func TestCLIConfigOverrides(t *testing.T) {
	path := configFile(t, `{"depth":0,"quiet":true,"max_matches":1,"json_output":true}`)
	if code, out, diag := cli(t, "x x x x x x", "-config", path, "-q=false", "-max-matches", "0", "x"); code != 0 || strings.Count(out, "\n") != 6 || diag != "" {
		t.Fatalf("overrides: %d %q %q", code, out, diag)
	}
	if code, out, diag := cli(t, "x", "-depth", "0", "-q", "x"); code != 0 || out != "" || diag != "" {
		t.Fatalf("quiet: %d %q %q", code, out, diag)
	}
}

func TestCLIListDecoders(t *testing.T) {
	code, out, diag := cli(t, "", "-list-decoders")
	want := strings.Join(slices.Sorted(maps.Keys(decoders.Default())), "\n") + "\n"
	if code != 0 || out != want || diag != "" {
		t.Fatalf("%d %q %q", code, out, diag)
	}
}

func TestInvalidConfigIsAtomic(t *testing.T) {
	t.Chdir(t.TempDir())
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, raw := range []string{`{"workers":1,"recursive":true,"depth":"oops"}`, `null`} {
		if err := os.WriteFile(".flagreprc", []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := search.LoadConfig()
		if err == nil || cfg.Recursive || cfg.Workers != search.DefaultConfig().Workers {
			t.Fatalf("%+v %v", cfg, err)
		}
	}
}

func TestGrepModes(t *testing.T) {
	for _, tc := range []struct {
		flags  []string
		want   string
		status int
	}{
		{[]string{"-c", "-max-matches", "1", "x"}, "(stdin):7\n", 0},
		{[]string{"-c", "z"}, "(stdin):0\n", 1},
		{[]string{"-o", "-max-matches", "2", "x"}, "x\nx\n", 0},
		{[]string{"-o", "-max-matches", "0", "x"}, strings.Repeat("x\n", 7), 0},
		{[]string{"-q", "x"}, "", 0}, {[]string{"-q", "z"}, "", 1},
		{[]string{"-l", "x"}, "(stdin)\n", 0},
	} {
		code, out, diag := cli(t, "xxxxxxx", append([]string{"-depth", "0"}, tc.flags...)...)
		if code != tc.status || out != tc.want || diag != "" {
			t.Errorf("%v: %d %q %q", tc.flags, code, out, diag)
		}
	}
}

func TestGlobStats(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.log", "skip.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("hit hit"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := cliInDir(t, dir, "", "-depth", "0", "-include", "*.txt,*.go", "-exclude", "skip*", "-stats", "-progress", "-l", "hit", "a.txt", "b.log", "skip.txt")
	if code != 0 || out != "a.txt\n" || !strings.HasPrefix(diag, "files=1 skipped=2 bytes=7 matches=1 duplicates=0 errors=0 elapsed=") || strings.Contains(diag, "\x1b") {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	code, out, diag = cliInDir(t, dir, "", "-depth", "0", "-include", "*.txt", "-exclude", "skip*", "-l", "hit", ".")
	if code != 0 || out != "a.txt\n" || diag != "" {
		t.Fatalf("%d %q %q", code, out, diag)
	}
}

func TestBufferedLimitAndStream(t *testing.T) {
	text := strings.Repeat("a", 1<<20) + "hit"
	code, out, diag := cli(t, text, "-max-input-mib", "1", "-depth", "0", "-json", "hit")
	var m search.Match
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &m) != nil || m.Offset != 1<<20 {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	code, out, diag = cli(t, text, "-max-input-mib", "1", "-depth", "0", "-e", "hit")
	if code != 2 || out != "" || !strings.Contains(diag, "exceeds 1 MiB") {
		t.Fatalf("%d %q %q", code, out, diag)
	}
}

func TestQuietWithReadError(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{{"hit", 0}, {"miss", 2}} {
		code, out, diag := cli(t, tc.input, "-depth", "0", "-q", "-stats", "hit", "missing", "-")
		if code != tc.want || out != "" || !strings.Contains(diag, "errors=1") || !strings.Contains(diag, "missing") {
			t.Fatalf("%d %q %q", code, out, diag)
		}
	}
}

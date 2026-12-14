package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omertheroot/flagrep/search"
)

func cli(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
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

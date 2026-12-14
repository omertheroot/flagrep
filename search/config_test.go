package search

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestInitConfig(t *testing.T) {
	dir := t.TempDir()
	custom := filepath.Join(dir, "nested", "my config.json")
	for _, tc := range []struct{ arg, want string }{
		{custom, custom},
		{dir, filepath.Join(dir, ".flagrep.json")},
		{filepath.Join(dir, "new") + string(os.PathSeparator), filepath.Join(dir, "new", ".flagrep.json")},
	} {
		path, err := InitConfig(tc.arg)
		if err != nil || path != tc.want {
			t.Fatalf("got %q, %v; want %q", path, err, tc.want)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		typ := reflect.TypeOf(Config{})
		for i := 0; i < typ.NumField(); i++ {
			name := typ.Field(i).Tag.Get("json")
			if len(fields[name]) == 0 || string(fields[name]) == "null" {
				t.Errorf("missing or null setting: %s", name)
			}
		}
		var got Config
		if err := json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(&got, DefaultConfig()) {
			t.Fatalf("unexpected defaults: %+v, %v", got, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal("config is not private")
		}
		if _, err := InitConfig(tc.arg); !errors.Is(err, os.ErrExist) {
			t.Fatalf("second init: %v", err)
		}
	}
}

func TestConfigPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())

	dir := filepath.Join(home, ".config", "flagrep")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		filepath.Join(dir, "config.json"),
		".flagreprc",
		".flagrep.json",
		filepath.Join(home, ".flagreprc"),
		filepath.Join(home, ".flagrep.json"),
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range paths {
		if got := FindConfigFile(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if err := os.Remove(want); err != nil {
			t.Fatal(err)
		}
	}
	if got := FindConfigFile(); got != "" {
		t.Fatalf("unexpected config: %q", got)
	}
}

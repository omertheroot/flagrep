package search

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Config holds the configuration values for flagrep
type Config struct {
	Recursive        bool     `json:"recursive"`
	IgnoreCase       bool     `json:"ignore_case"`
	Workers          int      `json:"workers"`
	Depth            int      `json:"depth"`
	Strict           bool     `json:"strict"`
	Expand           bool     `json:"expand"`
	Verbose          bool     `json:"verbose"`
	Context          int      `json:"context"` // -1 keeps the separate before/after settings.
	BeforeContext    int      `json:"before_context"`
	AfterContext     int      `json:"after_context"`
	UseRegex         bool     `json:"use_regex"`
	JSONOutput       bool     `json:"json_output"`
	ExcludeDirs      []string `json:"exclude_dirs"`
	EntropyThreshold float64  `json:"entropy_threshold"`
	MagicFilter      []string `json:"magic_filter"`
	TUIMode          bool     `json:"tui_mode"`
	OnlyMatching     bool     `json:"only_matching"`
	Count            bool     `json:"count"`
	FilesWithMatches bool     `json:"files_with_matches"`
	Quiet            bool     `json:"quiet"`
	Include          []string `json:"include"`
	Exclude          []string `json:"exclude"`
	Stats            bool     `json:"stats"`
	Progress         bool     `json:"progress"`
	MaxMatches       int      `json:"max_matches"`
	MaxInputMiB      int      `json:"max_input_mib"`
}

// DefaultConfig returns the default configuration
func DefaultConfig() *Config {
	return &Config{
		Recursive:        false,
		Workers:          10,
		Depth:            2,
		Context:          -1,
		Include:          []string{},
		Exclude:          []string{},
		MaxMatches:       5,
		MaxInputMiB:      32,
		BeforeContext:    10,
		AfterContext:     30,
		ExcludeDirs:      []string{".git", "node_modules", "__pycache__", ".venv", "venv"},
		EntropyThreshold: 0,
		MagicFilter:      []string{},
	}
}

// LoadConfig loads the configuration from standard locations
func LoadConfig() (*Config, error) {
	path := FindConfigFile()
	if path == "" {
		return DefaultConfig(), nil
	}
	return LoadConfigFile(path)
}

// LoadConfigFile loads one file over the built-in defaults without discovery.
func LoadConfigFile(path string) (*Config, error) {
	config := DefaultConfig()

	info, err := os.Stat(path)
	if err != nil {
		return config, err
	}
	if !info.Mode().IsRegular() {
		return config, fmt.Errorf("not a regular config file: %s", path)
	}
	f, err := os.OpenFile(path, readFlags, 0)
	if err != nil {
		return config, err
	}
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return config, err
	}
	if len(data) > limit {
		return config, fmt.Errorf("%s exceeds 1 MiB", path)
	}
	if err := decodeConfig(data, config); err != nil {
		return DefaultConfig(), fmt.Errorf("could not decode config file %s: %w", path, err)
	}
	return config, nil
}

func decodeConfig(data []byte, config *Config) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(config); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing data after config")
	}

	// encoding/json silently accepts null for scalars and string slice elements.
	tokens := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := tokens.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if token == nil {
			return fmt.Errorf("null is not allowed at byte %d", tokens.InputOffset())
		}
	}
}

func defaultConfigPath(home string) string {
	return filepath.Join(home, ".config", "flagrep", "config.json")
}

// FindConfigFile looks for a config file in standard locations
func FindConfigFile() string {
	var paths []string
	home, err := os.UserHomeDir()
	if err == nil {
		paths = append(paths, defaultConfigPath(home))
	}
	paths = append(paths, ".flagreprc", ".flagrep.json")
	if err == nil {
		paths = append(paths, filepath.Join(home, ".flagreprc"), filepath.Join(home, ".flagrep.json"))
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	return ""
}

// SaveConfig saves configuration to a file
func SaveConfig(config *Config, path string) error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	return savePrivate(path, data)
}

// InitConfig creates the default user config, a project config in a directory,
// or a file at the requested path. It returns the actual file name.
func InitConfig(path string) (string, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = defaultConfigPath(home)
	} else if info, err := os.Stat(path); (err == nil && info.IsDir()) || os.IsPathSeparator(path[len(path)-1]) {
		path = filepath.Join(path, ".flagrep.json")
	}
	return path, CreateSampleConfig(path)
}

// CreateSampleConfig writes all built-in settings without replacing an existing file.
func CreateSampleConfig(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := errors.Join(enc.Encode(DefaultConfig()), f.Close()); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

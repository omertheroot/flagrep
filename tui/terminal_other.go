//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package tui

import "errors"

func runInteractive(*TUI) error {
	return errors.New("interactive terminal mode is unsupported on this platform")
}

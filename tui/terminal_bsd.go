//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package tui

import "syscall"

const (
	readAttrs  = syscall.TIOCGETA
	writeAttrs = syscall.TIOCSETA
)

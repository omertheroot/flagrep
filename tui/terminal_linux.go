package tui

import "syscall"

const (
	readAttrs  = syscall.TCGETS
	writeAttrs = syscall.TCSETS
)

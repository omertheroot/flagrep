//go:build unix

package search

import "syscall"

// A regular file can be replaced by a FIFO between directory lookup and open.
const readFlags = syscall.O_NONBLOCK | syscall.O_NOCTTY

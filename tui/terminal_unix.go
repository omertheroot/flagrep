//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

func ttyIoctl(fd, request uintptr, ptr unsafe.Pointer) error {
	for {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(ptr))
		if errno == 0 {
			return nil
		}
		if errno != syscall.EINTR {
			return errno
		}
	}
}

// Use a private nonblocking descriptor: deadlines can interrupt reads without
// changing stdin's flags, consuming piped search data, or leaking a reader.
type ttyInput struct {
	file     *os.File
	ctx      context.Context
	sequence bool
	resized  func() bool
}

func (in *ttyInput) Read(p []byte) (int, error) {
	for {
		if err := in.ctx.Err(); err != nil {
			return 0, err
		}
		wait := 250 * time.Millisecond
		if in.sequence {
			wait = 80 * time.Millisecond
		}
		if err := in.file.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return 0, err
		}
		n, err := in.file.Read(p)
		if n != 0 || in.sequence || !errors.Is(err, os.ErrDeadlineExceeded) {
			return n, err
		}
		if in.resized() {
			return 0, errResize
		}
	}
}

func runInteractive(t *TUI) (err error) {
	var attrs syscall.Termios
	if ttyIoctl(os.Stdout.Fd(), readAttrs, unsafe.Pointer(&attrs)) != nil || os.Getenv("TERM") == "dumb" {
		return errors.New("interactive mode requires a terminal on stdout")
	}
	file, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	fd := file.Fd()
	if err := ttyIoctl(fd, readAttrs, unsafe.Pointer(&attrs)); err != nil {
		return err
	}
	raw := attrs
	raw.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.ISIG | syscall.IEXTEN
	raw.Iflag &^= syscall.IXON | syscall.ICRNL | syscall.INLCR | syscall.IGNCR
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 1, 0
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	in := &ttyInput{file: file, ctx: ctx}
	t.input = bufio.NewReader(in)
	t.sequence = func(active bool) { in.sequence = active }
	t.ctx = ctx
	t.size = func() (int, int) {
		var ws struct{ Row, Col, X, Y uint16 }
		if ttyIoctl(os.Stdout.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&ws)) != nil {
			return 80, 24
		}
		return int(ws.Col), int(ws.Row)
	}
	// Check dimensions on the existing input deadline so resizing doesn't
	// interrupt an escape sequence or require a concurrent renderer.
	width, height := t.size()
	in.resized = func() bool {
		w, h := t.size()
		changed := w != width || h != height
		width, height = w, h
		return changed
	}
	enter := func() error {
		if err := ttyIoctl(fd, writeAttrs, unsafe.Pointer(&raw)); err != nil {
			return err
		}
		_, err := fmt.Print("\x1b[?1049h\x1b[?25l\x1b[?2004h")
		return err
	}
	leave := func() error {
		modeErr := ttyIoctl(fd, writeAttrs, unsafe.Pointer(&attrs))
		_, displayErr := fmt.Print("\x1b[0m\x1b[?2004l\x1b[?25h\x1b[?1049l")
		return errors.Join(modeErr, displayErr)
	}
	defer func() { err = errors.Join(err, leave()) }()
	if err := enter(); err != nil {
		return err
	}
	t.edit = func(path string) {
		if err := leave(); err != nil {
			t.fail(err)
			return
		}
		// Editors expect blocking reads, even when stdin was a pipe.
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err == nil {
			defer tty.Close()
			err = runEditor(ctx, tty, path)
		}
		if err != nil {
			t.statusMessage = "Editor failed: " + err.Error()
		}
		if err := enter(); err != nil {
			t.fail(err)
		}
	}
	for t.running && ctx.Err() == nil {
		t.render()
		t.handleInput()
	}
	return t.err
}

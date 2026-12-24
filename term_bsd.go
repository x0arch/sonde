//go:build darwin || freebsd || openbsd || netbsd

package main

import (
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

type termState struct {
	termios syscall.Termios
}

type termWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func initPlatformConsole() bool {
	return true
}

func enableRawTerminal(f *os.File) (*termState, error) {
	if f == nil {
		return nil, syscall.EBADF
	}
	var orig syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCGETA),
		uintptr(unsafe.Pointer(&orig)),
	)
	if errno != 0 {
		return nil, errno
	}
	raw := orig
	raw.Iflag &^= syscall.ICRNL | syscall.IXON
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	_, _, errno = syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCSETA),
		uintptr(unsafe.Pointer(&raw)),
	)
	if errno != 0 {
		return nil, errno
	}
	return &termState{termios: orig}, nil
}

func restoreTerminal(f *os.File, st *termState) {
	if f == nil || st == nil {
		return
	}
	_, _, _ = syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCSETA),
		uintptr(unsafe.Pointer(&st.termios)),
	)
}

func GetTerminalSize(f *os.File) (cols, rows int) {
	for _, cand := range []*os.File{f, os.Stdout, os.Stderr, os.Stdin} {
		if cand == nil {
			continue
		}
		var ws termWinsize
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			cand.Fd(),
			uintptr(syscall.TIOCGWINSZ),
			uintptr(unsafe.Pointer(&ws)),
		)
		if errno == 0 && ws.Col >= 40 {
			return int(ws.Col), int(ws.Row)
		}
	}
	return 0, 0
}

func IsTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	var t syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCGETA),
		uintptr(unsafe.Pointer(&t)),
	)
	return errno == 0
}

func watchTermResize(stopCh <-chan struct{}, onResize func()) {
	winchCh := make(chan os.Signal, 4)
	signal.Notify(winchCh, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(winchCh)
		for {
			select {
			case <-stopCh:
				return
			case <-winchCh:
				if onResize != nil {
					onResize()
				}
			}
		}
	}()
}

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

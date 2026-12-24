//go:build windows

package main

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	cpUTF8 = 65001

	enableProcessedInput       uint32 = 0x0001
	enableLineInput            uint32 = 0x0002
	enableEchoInput            uint32 = 0x0004
	enableWindowInput          uint32 = 0x0008
	enableVirtualTerminalInput uint32 = 0x0200

	enableProcessedOutput           uint32 = 0x0001
	enableVirtualTerminalProcessing uint32 = 0x0004
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode             = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
	procGetConsoleCP               = kernel32.NewProc("GetConsoleCP")
	procSetConsoleCP               = kernel32.NewProc("SetConsoleCP")
	procGetConsoleOutputCP         = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP         = kernel32.NewProc("SetConsoleOutputCP")
)

type coord struct {
	X int16
	Y int16
}

type smallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type consoleScreenBufferInfo struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

type termState struct {
	stdinMode     uint32
	hasStdinMode  bool
	stdoutMode    uint32
	hasStdoutMode bool
	inputCP       uint32
	outputCP      uint32
}

func enableVTOutput(f *os.File) (enabled bool, isConsole bool) {
	if f == nil {
		return false, false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return false, false
	}
	desired := mode | enableProcessedOutput | enableVirtualTerminalProcessing
	r2, _, _ := procSetConsoleMode.Call(f.Fd(), uintptr(desired))
	return r2 != 0, true
}

func initPlatformConsole() bool {
	_, _, _ = procSetConsoleCP.Call(uintptr(cpUTF8))
	_, _, _ = procSetConsoleOutputCP.Call(uintptr(cpUTF8))

	stdoutOK, stdoutIsConsole := enableVTOutput(os.Stdout)
	_, _ = enableVTOutput(os.Stderr)

	if stdoutIsConsole && !stdoutOK && os.Getenv("WT_SESSION") == "" && os.Getenv("TERM") == "" {
		return false
	}
	return true
}

func enableRawTerminal(f *os.File) (*termState, error) {
	if f == nil {
		return nil, syscall.EINVAL
	}
	st := &termState{}

	var inMode uint32
	r1, _, err := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&inMode)))
	if r1 == 0 {
		return nil, err
	}
	st.stdinMode = inMode
	st.hasStdinMode = true

	if os.Stdout != nil {
		var outMode uint32
		rOut, _, _ := procGetConsoleMode.Call(os.Stdout.Fd(), uintptr(unsafe.Pointer(&outMode)))
		if rOut != 0 {
			st.stdoutMode = outMode
			st.hasStdoutMode = true
		}
	}

	inCP, _, _ := procGetConsoleCP.Call()
	outCP, _, _ := procGetConsoleOutputCP.Call()
	st.inputCP = uint32(inCP)
	st.outputCP = uint32(outCP)

	_, _, _ = procSetConsoleCP.Call(uintptr(cpUTF8))
	_, _, _ = procSetConsoleOutputCP.Call(uintptr(cpUTF8))
	if st.hasStdoutMode {
		_, _, _ = procSetConsoleMode.Call(
			os.Stdout.Fd(),
			uintptr(st.stdoutMode|enableProcessedOutput|enableVirtualTerminalProcessing),
		)
	}

	rawMode := (inMode &^ (enableProcessedInput | enableLineInput | enableEchoInput)) |
		enableWindowInput | enableVirtualTerminalInput
	r2, _, err := procSetConsoleMode.Call(f.Fd(), uintptr(rawMode))
	if r2 == 0 {
		restoreTerminal(f, st)
		return nil, err
	}
	return st, nil
}

func restoreTerminal(f *os.File, st *termState) {
	if st == nil {
		return
	}
	if f != nil && st.hasStdinMode {
		_, _, _ = procSetConsoleMode.Call(f.Fd(), uintptr(st.stdinMode))
	}
	if os.Stdout != nil && st.hasStdoutMode {
		_, _, _ = procSetConsoleMode.Call(os.Stdout.Fd(), uintptr(st.stdoutMode))
	}
	if st.inputCP != 0 {
		_, _, _ = procSetConsoleCP.Call(uintptr(st.inputCP))
	}
	if st.outputCP != 0 {
		_, _, _ = procSetConsoleOutputCP.Call(uintptr(st.outputCP))
	}
}

func GetTerminalSize(f *os.File) (cols, rows int) {
	for _, cand := range []*os.File{f, os.Stdout, os.Stderr, os.Stdin} {
		if cand == nil {
			continue
		}
		var info consoleScreenBufferInfo
		r1, _, _ := procGetConsoleScreenBufferInfo.Call(cand.Fd(), uintptr(unsafe.Pointer(&info)))
		if r1 == 0 {
			continue
		}
		c := int(info.Window.Right - info.Window.Left + 1)
		r := int(info.Window.Bottom - info.Window.Top + 1)
		if c >= 40 && r > 0 {
			return c, r
		}
	}
	return 0, 0
}

func IsTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r1 != 0
}

func watchTermResize(stopCh <-chan struct{}, onResize func()) {
	go func() {
		lastCols, lastRows := GetTerminalSize(os.Stdout)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				cols, rows := GetTerminalSize(os.Stdout)
				if cols != lastCols || rows != lastRows {
					lastCols, lastRows = cols, rows
					if onResize != nil {
						onResize()
					}
				}
			}
		}
	}()
}

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

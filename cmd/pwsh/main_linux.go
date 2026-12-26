//go:build bundled

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/outmost9271/pwshlink/internal/bundle"
	"github.com/outmost9271/pwshlink/internal/link"
)

func run() error {
	// The embedded ssh helper is started inside the runtime cache, not the launch directory.
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	dir := os.Getenv("PWSHLINK_CLIENT_DIR")
	if dir == "" {
		dir = filepath.Join(cwd, link.ClientFolder)
	} else if !filepath.IsAbs(dir) {
		return fmt.Errorf("PWSHLINK_CLIENT_DIR 必须是绝对路径")
	}
	if err := os.Setenv("PWSHLINK_LAUNCH_DIR", cwd); err != nil {
		return err
	}
	if _, err := link.LoadClient(dir, nil, nil); err != nil {
		return err
	}
	if err := os.Setenv("PWSHLINK_CLIENT_DIR", dir); err != nil {
		return err
	}
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	for _, arg := range os.Args[1:] {
		s := strings.ToLower(arg)
		if s == "-command" || s == "-c" || s == "-file" || s == "-f" {
			break
		}
		if strings.HasPrefix(s, "-noni") || s == "--noninteractive" {
			interactive = false
		}
	}
	if err := os.Setenv("PWSHLINK_INTERACTIVE", fmt.Sprint(interactive)); err != nil {
		return err
	}
	cache, err := bundle.ClientDir()
	if err != nil {
		return err
	}
	path := cache
	if other := os.Getenv("PATH"); other != "" {
		path += ":" + other
	}
	if err := os.Setenv("PATH", path); err != nil {
		return err
	}
	exe := filepath.Join(cache, "pwsh")
	// Use a plain ASCII OSC 0 title for terminal emulators that decode titles
	// separately from UTF-8 console text. Never emit it into commands or pipes.
	if interactive && len(os.Args) == 1 && term.IsTerminal(int(os.Stdout.Fd())) {
		if name := os.Getenv("TERM"); name != "" && name != "dumb" && name != "linux" {
			fmt.Fprint(os.Stdout, "\x1b]0;PwshLink - PowerShell 7\a")
		}
	}
	return syscall.Exec(exe, append([]string{exe}, os.Args[1:]...), os.Environ())
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "PwshLink:", err)
		os.Exit(1)
	}
}

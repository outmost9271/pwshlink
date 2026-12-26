// Private ssh executable invoked by PowerShell's SSHConnectionInfo.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/outmost9271/pwshlink/internal/link"
)

func run() error {
	dir := os.Getenv("PWSHLINK_CLIENT_DIR")
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("请通过 pwsh 启动")
	}
	var ask link.Prompt
	if os.Getenv("PWSHLINK_INTERACTIVE") == "true" {
		ask = link.TerminalPrompt
	}
	c, err := link.LoadClient(dir, os.Args[1:], ask)
	if err != nil {
		return err
	}
	return c.Connect(os.Stdin, os.Stdout, os.Stderr)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "PwshLink:", err)
		os.Exit(1)
	}
}

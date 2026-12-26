//go:build bundled

package link

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual embedded Go SSH helper under a controlling terminal. stdin and
// stdout belong to the PSRP protocol, so trust/password prompts must use /dev/tty.
func TestInteractiveLogin(t *testing.T) {
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("util-linux script is not installed")
	}
	launcher, err := filepath.Abs("../../dist/pwsh")
	must(t, err)
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CACHE_HOME", d)
	t.Setenv("PWSHLINK_CLIENT_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("POWERSHELL_TELEMETRY_OPTOUT", "1")
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv("TERM", "dumb")
	cmd := exec.Command(launcher, "-NoProfile", "-NonInteractive", "-Command", "$PSHOME")
	cmd.Dir = d
	out, err := cmd.Output()
	must(t, err)
	pwsh := filepath.Join(strings.TrimSpace(string(out)), "pwsh")
	serverDir := filepath.Join(d, ServerFolder)
	u, err := LoadUsers(serverDir)
	must(t, err)
	const dummy = "test-password-not-stored"
	must(t, u.Set("trial", []byte(dummy)))
	must(t, u.Save(serverDir))
	s, err := LoadServer(serverDir)
	must(t, err)
	addr := start(t, s, pwsh, "127.0.0.1")
	c := freshClient(t)
	setTarget(t, c, addr)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	command := fmt.Sprintf(`exec '%s' -NoLogo -NoProfile -Command 'Invoke-Command -HostName 127.0.0.1 -Port %d -UserName trial -ErrorAction Stop { "PASSWORD-OK" }'`, strings.ReplaceAll(launcher, "'", `'\''`), c.Port)
	cmd = exec.CommandContext(ctx, script, "-qec", command, "/dev/null")
	cmd.Dir = d
	input, err := cmd.StdinPipe()
	must(t, err)
	defer input.Close()
	output, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	var transcript strings.Builder
	stage := 0
	reader := bufio.NewReader(output)
	for {
		b, err := reader.ReadByte()
		if err != nil {
			break
		}
		transcript.WriteByte(b)
		if stage == 0 && strings.Contains(transcript.String(), "[回车] 拒绝：") {
			fmt.Fprintln(input, "1")
			stage++
		}
		if stage == 1 && strings.Contains(transcript.String(), "PwshLink 密码：") {
			fmt.Fprintln(input, dummy)
			stage++
		}
	}
	err = cmd.Wait()
	text := transcript.String()
	if err != nil || stage != 2 || !strings.Contains(text, "PASSWORD-OK") || strings.Contains(text, dummy) {
		t.Fatalf("interactive PSRP: stage=%d %v %q", stage, err, strings.ReplaceAll(text, dummy, "[redacted]"))
	}
	for _, name := range []string{"known_hosts.sha256", "id_ed25519", "id_ed25519.pub"} {
		if _, err := os.Stat(filepath.Join(d, ClientFolder, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected file after password login with temporary trust: %s", name)
		}
	}
}

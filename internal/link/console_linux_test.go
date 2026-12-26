//go:build bundled

package link

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run a real PowerShell console (including PSReadLine), not pwsh -Command.
// The console can leave its controlling terminal in non-canonical mode.
func TestConsoleTrust(t *testing.T) {
	d := t.TempDir()
	launcher, err := filepath.Abs("../../dist/pwsh")
	must(t, err)
	t.Setenv("HOME", d)
	t.Setenv("XDG_CACHE_HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("PWSHLINK_CLIENT_DIR", "")
	t.Setenv("POWERSHELL_TELEMETRY_OPTOUT", "1")
	t.Setenv("POWERSHELL_UPDATECHECK", "Off")
	t.Setenv("TERM", "xterm-256color")
	probe := exec.Command(launcher, "-NoProfile", "-NonInteractive", "-Command", "$PSHOME")
	probe.Dir = d
	out, err := probe.Output()
	must(t, err)
	c := clientWithKey(t, filepath.Join(d, ClientFolder))
	s := serverFor(t, c)
	addr := start(t, s, filepath.Join(strings.TrimSpace(string(out)), "pwsh"), "127.0.0.1")
	setTarget(t, c, addr)
	must(t, os.WriteFile(filepath.Join(c.dir, "config.json"), []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, c.Port)), 0600))

	master, slave := openPTY(t)
	fd := int(master.Fd())
	cmd := exec.Command(launcher)
	cmd.Dir = d
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	must(t, cmd.Start())
	defer func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); _ = cmd.Wait() }()
	send := func(text string) { t.Helper(); _, err := master.WriteString(text); must(t, err) }
	pending := ""
	wait := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		var buf [4096]byte
		for !strings.Contains(pending, want) {
			ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, max(0, int(time.Until(deadline).Milliseconds())+1))
			if err == unix.EINTR {
				continue
			}
			must(t, err)
			if ready == 0 || time.Now().After(deadline) {
				t.Fatalf("timeout waiting for %q; console: %q", want, pending)
			}
			n, err := master.Read(buf[:])
			must(t, err)
			pending += string(buf[:n])
			// Respond to PSReadLine's cursor position queries as a terminal would.
			for strings.Contains(pending, "\x1b[6n") {
				pending = strings.Replace(pending, "\x1b[6n", "", 1)
				send("\x1b[3;12R")
			}
		}
		pending = strings.SplitN(pending, want, 2)[1]
	}
	prompt := "PS " + d + "> "
	wait("\x1b]0;PwshLink - PowerShell 7\a")
	wait(prompt)
	request := func() {
		t.Helper()
		send("Enter-PSSession -HostName win\r")
		wait("[回车] 拒绝：")
	}
	request()
	send("\r")
	wait("未信任服务端，已取消")
	wait(prompt)
	request()
	send("2")
	wait("2") // The choice must echo even when PSReadLine has disabled kernel echo.
	send("\x03")
	wait("输入已取消")
	wait(prompt)
	pin := filepath.Join(c.dir, "known_hosts.sha256")
	for _, input := range []string{"1\r", "2\r"} {
		request()
		send(input)
		wait("[win]: PS ")
		send("Exit-PSSession\r")
		wait(prompt)
		if input == "1\r" {
			if _, err := os.Stat(pin); !os.IsNotExist(err) {
				t.Fatal("unexpected pin")
			}
		} else if !bytes.Contains(file(t, pin), []byte(addr)) {
			t.Fatal("pin not saved")
		}
	}
	// A new login should use the saved host key without another prompt.
	send("Enter-PSSession -HostName win\r")
	wait("[win]: PS ")
	send("Exit-PSSession\r")
	wait(prompt)
}

func openPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	must(t, err)
	t.Cleanup(func() { master.Close() })
	fd := int(master.Fd())
	must(t, unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	must(t, err)
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	must(t, err)
	t.Cleanup(func() { slave.Close() })
	must(t, unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 160}))
	return master, slave
}

func TestPromptTimeoutRestoresTerminal(t *testing.T) {
	master, slave := openPTY(t)
	fd := int(master.Fd())
	before, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	must(t, err)
	tty, err := os.OpenFile(slave.Name(), os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	must(t, err)
	defer tty.Close()
	if answer, err := promptTTY(tty, "test: ", true, 50*time.Millisecond); answer != "" || err == nil || !strings.Contains(err.Error(), "输入超时") {
		t.Fatalf("expected prompt timeout, got %v", err)
	}
	after, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	must(t, err)
	if *after != *before {
		t.Fatal("terminal settings not restored on timeout")
	}
}

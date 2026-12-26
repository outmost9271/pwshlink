//go:build bundled

package link

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestPSRP(t *testing.T) {
	launcher, err := filepath.Abs("../../dist/pwsh")
	must(t, err)
	d := t.TempDir()
	clientDir := filepath.Join(d, ClientFolder)
	// The test must work even when no ssh or pwsh exists on the system search path.
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("XDG_CACHE_HOME", d)
	t.Setenv("PWSHLINK_CLIENT_DIR", "")
	t.Setenv("PATH", "/absent")
	t.Setenv("POWERSHELL_TELEMETRY_OPTOUT", "1")
	for _, k := range []string{"PSModulePath", "DOTNET_ROOT"} {
		t.Setenv(k, "")
	}
	run := func(script string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, launcher, "-NoProfile", "-NonInteractive", "-Command", script)
		cmd.Dir = d
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	transport, err := run(`(Get-Command ssh).Source`)
	must(t, err)
	if !strings.HasPrefix(transport, d+"/pwsh-link/") {
		t.Fatalf("not bundled: %s", transport)
	}
	pwsh := filepath.Join(filepath.Dir(transport), "pwsh")
	c := clientWithKey(t, clientDir)
	s := serverFor(t, c)
	// Registered before start's cleanup, so the server has to stop with the session still open.
	var conn *ssh.Client
	t.Cleanup(func() {
		if conn != nil {
			_ = conn.Close()
		}
	})
	addr := start(t, s, pwsh, "127.0.0.1")
	setTarget(t, c, addr)
	must(t, os.WriteFile(filepath.Join(clientDir, "config.json"), []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, c.Port)), 0600))
	if out, err := run(`$ErrorActionPreference='Stop'; New-PSSession -HostName win`); err == nil || !strings.Contains(out, "尚未信任") {
		t.Fatalf("noninteractive first connection: %v %s", err, out)
	}
	c.ask = func(_ string, _ bool) (string, error) { return "2", nil }
	must(t, c.verify(s.Host.PublicKey()))
	out, err := run(`
$ErrorActionPreference='Stop'
$s=New-PSSession -HostName win
try {
    Invoke-Command -Session $s { $value=123; $remotePID=$PID }
    $result=Invoke-Command -Session $s { [pscustomobject]@{ n=$value+1; pid=$remotePID; name='测试✓' } }
    if($result.n -ne 124 -or $result.pid -eq $PID -or $result.name -ne '测试✓'){throw 'PSRP object round-trip failed'}
    $dir=$env:HOME
    [IO.File]::WriteAllBytes("$dir/input.bin",[byte[]](0..255)*4096)
    Copy-Item "$dir/input.bin" "$dir/remote.bin" -ToSession $s
    Copy-Item "$dir/remote.bin" "$dir/output.bin" -FromSession $s
    if((Get-FileHash "$dir/input.bin").Hash -ne (Get-FileHash "$dir/output.bin").Hash){throw 'copy failed'}
    'PSRP-OK'
} finally { Remove-PSSession $s }
`)
	if err != nil || !strings.Contains(out, "PSRP-OK") {
		t.Fatalf("PSRP: %v %s", err, out)
	}
	// Verify the published client forwards all three native overrides to the SSH helper.
	must(t, os.WriteFile(filepath.Join(clientDir, "config.json"), []byte(`{"host":"::1","port":1,"key_file":"missing"}`), 0600))
	out, err = run(fmt.Sprintf(`Invoke-Command -HostName 127.0.0.1 -Port %d -KeyFilePath "$env:HOME/pwsh-client/id_ed25519" -ErrorAction Stop { 'CLI-OK' }`, c.Port))
	if err != nil || !strings.Contains(out, "CLI-OK") {
		t.Fatalf("PSRP overrides: %v %s", err, out)
	}
	// Shut down the server with a live subsystem, not just idle sockets.
	conn, err = ssh.Dial("tcp", addr, c.sshConfig())
	must(t, err)
	sess, err := conn.NewSession()
	must(t, err)
	must(t, sess.RequestSubsystem("powershell"))
}

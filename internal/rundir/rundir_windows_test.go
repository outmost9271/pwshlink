package rundir

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func checkExists(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if (want && err != nil) || (!want && !errors.Is(err, os.ErrNotExist)) {
		t.Fatalf("%s: want exists=%t, got %v", path, want, err)
	}
}

func TestTempParent(t *testing.T) {
	userTemp := t.TempDir()
	t.Setenv("TMP", userTemp)
	t.Setenv("TEMP", userTemp)
	got, err := tempParent(false)
	must(t, err)
	if !strings.EqualFold(got, userTemp) {
		t.Fatalf("user temp: %s", got)
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		win, err := windows.GetSystemWindowsDirectory()
		must(t, err)
		got, err = tempParent(true)
		must(t, err)
		if !strings.EqualFold(got, filepath.Join(win, "Temp")) {
			t.Fatalf("system temp: %s", got)
		}
	}
}

func TestParentPermissions(t *testing.T) {
	for _, tc := range []struct {
		sddl string
		want bool
	}{
		{"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;CI;0x100026;;;BU)(A;OICIIO;GA;;;CO)", true},
		{"O:BAD:P(A;;FA;;;BA)(A;;0x40;;;BU)", false},
		{"O:SYD:P(A;;FA;;;WD)", false},
		{"O:BUD:P(A;;FA;;;BA)", false},
		{"O:SY", false},
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.sddl)
		must(t, err)
		if safeParent(sd) != tc.want {
			t.Errorf("unexpected permissions: %s", tc.sddl)
		}
	}
}

// Never run the reaper on real Temp directories in tests.
func TestRuntimeLifecycle(t *testing.T) {
	for _, admin := range []bool{false, true} {
		name := "user"
		if admin {
			name = "admin"
		}
		t.Run(name, func(t *testing.T) {
			if admin && !windows.GetCurrentProcessToken().IsElevated() {
				t.Skip("requires elevation")
			}
			parent := t.TempDir()
			sd, err := runtimeSecurity(admin)
			must(t, err)
			d, err := newIn(parent, sd)
			must(t, err)
			base := d.base
			file := filepath.Join(d.Path(), "pwsh.exe")
			must(t, os.WriteFile(file, []byte("test"), 0600))
			second, err := newIn(parent, sd)
			must(t, err)
			checkExists(t, file, true) // A live but idle server must survive.
			must(t, second.Close())
			checkExists(t, second.base, false)

			// Process termination closes handles without running deferred cleanup.
			must(t, windows.CloseHandle(d.lock))
			must(t, windows.CloseHandle(d.dir))
			third, err := newIn(parent, sd)
			must(t, err)
			checkExists(t, base, false)
			must(t, third.Close())
		})
	}
}

func TestConcurrentServers(t *testing.T) {
	parent := t.TempDir()
	sd, err := runtimeSecurity(false)
	must(t, err)
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			for range 5 {
				d, err := newIn(parent, sd)
				if err != nil {
					t.Error(err)
					return
				}
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	group.Wait()
	entries, err := os.ReadDir(parent)
	must(t, err)
	if len(entries) != 0 {
		t.Fatalf("unexpected leftovers: %v", entries)
	}
}

func TestSkipUnknownDirectories(t *testing.T) {
	parent := t.TempDir()
	sd, err := runtimeSecurity(false)
	must(t, err)
	d, err := newIn(parent, sd)
	must(t, err)
	must(t, windows.CloseHandle(d.lock))
	must(t, windows.CloseHandle(d.dir))
	base := d.base
	lock := filepath.Join(base, marker)
	must(t, os.Remove(lock))
	reap(parent, sd)
	checkExists(t, d.Path(), true) // No marker, as in older versions.
	must(t, os.WriteFile(lock, []byte("not a marker"), 0600))
	reap(parent, sd)
	checkExists(t, d.Path(), true)
	must(t, os.WriteFile(lock, nil, 0600))
	adminSD, err := runtimeSecurity(true)
	must(t, err)
	reap(parent, adminSD) // Same name, wrong owner/ACL.
	checkExists(t, d.Path(), true)
	unknown := filepath.Join(parent, "PwshLink-run-unrelated")
	must(t, os.Rename(base, unknown))
	reap(parent, sd)
	checkExists(t, unknown, true)
}

func TestSkipReparsePoint(t *testing.T) {
	parent := t.TempDir()
	sd, err := runtimeSecurity(false)
	must(t, err)
	d, err := newIn(t.TempDir(), sd)
	must(t, err)
	must(t, windows.CloseHandle(d.lock))
	must(t, windows.CloseHandle(d.dir))
	base := d.base
	alias := filepath.Join(parent, filepath.Base(base))
	if err := os.Symlink(base, alias); err != nil {
		t.Skip(err)
	}
	reap(parent, sd)
	checkExists(t, d.Path(), true)
	checkExists(t, alias, true)
}

func TestRetryBusyPayload(t *testing.T) {
	parent := t.TempDir()
	sd, err := runtimeSecurity(false)
	must(t, err)
	d, err := newIn(parent, sd)
	must(t, err)
	f, err := os.Create(filepath.Join(d.Path(), "busy.dll"))
	must(t, err)
	defer f.Close()
	if err := d.Close(); err == nil {
		t.Fatal("expected sharing violation")
	}
	checkExists(t, filepath.Join(d.base, marker), true)
	must(t, f.Close())
	reap(parent, sd)
	checkExists(t, d.base, false)
}

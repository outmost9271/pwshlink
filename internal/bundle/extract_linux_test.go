//go:build bundled

package bundle

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsBundle(t *testing.T) {
	data, err := os.ReadFile("assets/PowerShell-7.6.11-win-x64.zip")
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	if err := unpack(d, data, "wrong", true); err == nil {
		t.Fatal("bad digest accepted")
	}
	if err := unpack(d, data, "6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a", true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pwsh.exe", "System.Management.Automation.dll", "coreclr.dll", "LICENSE.txt", "licenses/Go.txt"} {
		st, err := os.Stat(filepath.Join(d, name))
		if err != nil || st.Size() == 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

package link

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestTrust(t *testing.T) {
	c := freshClient(t)
	key := freshClient(t).signer.PublicKey()
	pin := filepath.Join(c.dir, "known_hosts.sha256")
	if c.verify(key) == nil {
		t.Fatal("unknown host accepted silently")
	}
	var choice string
	c.ask = func(_ string, _ bool) (string, error) { return choice, nil }
	if c.verify(key) == nil {
		t.Fatal("empty choice accepted")
	}
	choice = "1"
	must(t, c.verify(key))
	if _, err := os.Stat(pin); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("one-time trust persisted")
	}
	choice = "2"
	must(t, c.verify(key))
	c.ask = nil
	must(t, c.verify(key))
	if c.verify(freshClient(t).signer.PublicKey()) == nil {
		t.Fatal("changed host trusted")
	}
	c.Port++
	if c.verify(key) == nil {
		t.Fatal("trust crossed port boundary")
	}
	if !strings.Contains(string(file(t, pin)), ssh.FingerprintSHA256(key)) {
		t.Fatal("fingerprint not stored")
	}
}

func TestClientDoesNotGenerateKeys(t *testing.T) {
	d := folder(t)
	for _, args := range [][]string{nil, {"-s", "win", "powershell"}} {
		c, err := LoadClient(d, args, nil)
		must(t, err)
		if c.signer != nil || len(c.sshConfig().Auth) != 1 {
			t.Fatal("expected password-only client")
		}
	}
	if _, err := LoadClient(d, []string{"-i", "missing", "-s", "win", "powershell"}, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("explicit missing private key must fail")
	}
	entries, err := os.ReadDir(d)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("unexpected generated client files: %v", entries)
	}
	private := filepath.Join(d, "id_ed25519")
	_, err = keyPair(private)
	must(t, err)
	must(t, os.Remove(private+".pub"))
	c, err := LoadClient(d, []string{"-s", "win", "powershell"}, nil)
	must(t, err)
	if _, err := os.Stat(private + ".pub"); !errors.Is(err, os.ErrNotExist) || c.signer == nil {
		t.Fatal("loading an existing private key should not generate a public key")
	}
}

func TestClientKeyPrecedence(t *testing.T) {
	c := freshClient(t)
	t.Setenv("PWSHLINK_LAUNCH_DIR", filepath.Dir(c.dir))
	other, err := keyPair(filepath.Join(c.dir, "other_key"))
	must(t, err)
	config := filepath.Join(c.dir, "config.json")
	must(t, os.WriteFile(config, []byte(`{"key_file":"other_key"}`), 0600))
	args := []string{"-s", "win", "powershell"}
	n, err := LoadClient(c.dir, args, nil)
	must(t, err)
	if !bytes.Equal(n.signer.PublicKey().Marshal(), other.PublicKey().Marshal()) {
		t.Fatal("configuration ignored")
	}
	cli := append([]string{"-i", filepath.Join(filepath.Base(c.dir), "id_ed25519")}, args...)
	n, err = LoadClient(c.dir, cli, nil)
	must(t, err)
	if !bytes.Equal(n.signer.PublicKey().Marshal(), c.signer.PublicKey().Marshal()) {
		t.Fatal("command line override ignored")
	}
	must(t, os.Remove(filepath.Join(c.dir, "other_key")))
	if _, err := LoadClient(c.dir, args, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("must not fall back when a configured key is missing")
	}
	_, err = LoadClient(c.dir, cli, nil)
	must(t, err)
}

func TestNativeOptions(t *testing.T) {
	c := freshClient(t)
	key := filepath.Join(c.dir, "id_ed25519")
	n, err := LoadClient(c.dir, []string{"-i", key, "-l", "alice", "-p", "2233", "-s", "::1", "powershell"}, nil)
	must(t, err)
	if n.Username != "alice" || address(n.Host, n.Port) != "[::1]:2233" {
		t.Fatal("native options ignored")
	}
	for _, args := range []string{"-o StrictHostKeyChecking=no -s win powershell", "-s win sftp", "-s win powershell extra", "-s", "-p 0 -s win powershell", "-s 0.0.0.0 powershell"} {
		if _, err := LoadClient(c.dir, strings.Fields(args), nil); err == nil {
			t.Fatal("unexpectedly accepted:", args)
		}
	}
}

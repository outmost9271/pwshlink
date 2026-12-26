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

func TestDefaultsAndKeys(t *testing.T) {
	d := folder(t)
	_, err := LoadServer(d)
	must(t, err)
	if _, err := os.Stat(filepath.Join(d, UserFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a password store without a password account")
	}
	for _, f := range []string{"host_key", "host_key.pub", "config.json", "authorized_keys"} {
		file(t, filepath.Join(d, f))
	}
	key := file(t, filepath.Join(d, "host_key"))
	c := freshClient(t)
	other := freshClient(t)
	entry := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.signer.PublicKey())))
	keys := "\ufeff# test\r\n\r\n" + entry + " workstation\r\n" + string(ssh.MarshalAuthorizedKey(other.signer.PublicKey()))
	must(t, os.WriteFile(filepath.Join(d, "authorized_keys"), []byte(keys), 0600))
	s, err := LoadServer(d)
	must(t, err)
	if s.Addresses() != "0.0.0.0:22, [::]:22" || c.Port != 22 || s.initialKeyCount != 2 {
		t.Fatalf("unexpected defaults %+v", s.ServerOptions)
	}
	if !bytes.Equal(key, file(t, filepath.Join(d, "host_key"))) {
		t.Fatal("private key overwritten")
	}
	must(t, os.Remove(filepath.Join(d, "host_key.pub")))
	reloaded, err := LoadServer(d)
	must(t, err)
	if ssh.FingerprintSHA256(s.Host.PublicKey()) != ssh.FingerprintSHA256(reloaded.Host.PublicKey()) {
		t.Fatal("host identity not stable")
	}
	must(t, os.WriteFile(filepath.Join(d, "config.json"), []byte(`{"listen_ips":["127.0.0.1"],"port":22468,"key_user":"local"}`), 0600))
	s, err = LoadServer(d)
	must(t, err)
	if s.Addresses() != "127.0.0.1:22468" || s.KeyUser != "local" {
		t.Fatal("custom settings ignored")
	}
	must(t, os.WriteFile(filepath.Join(d, "authorized_keys"), []byte(`command="restricted" `+entry), 0600))
	if _, err := LoadServer(d); err == nil {
		t.Fatal("unsupported key restriction ignored")
	}
	must(t, os.WriteFile(filepath.Join(d, "host_key.pub"), ssh.MarshalAuthorizedKey(other.signer.PublicKey()), 0600))
	if _, err := loadHost(d); err == nil {
		t.Fatal("mismatched public key accepted")
	}
	must(t, os.Remove(filepath.Join(d, "host_key")))
	if _, err := loadHost(d); err == nil {
		t.Fatal("lost host key silently replaced")
	}
}

func TestServerFlagPrecedence(t *testing.T) {
	d := folder(t)
	path := filepath.Join(d, "config.json")
	s, err := LoadServer(d, "-ip", "127.0.0.1", "-port", "2222")
	must(t, err)
	if s.Addresses() != "127.0.0.1:2222" {
		t.Fatal(s.Addresses())
	}
	s, err = LoadServer(d)
	must(t, err)
	if s.Addresses() != "0.0.0.0:22, [::]:22" {
		t.Fatal("flags persisted on first run")
	}
	config := []byte(`{"listen_ips":["::1"],"port":2200,"key_user":"test"}`)
	must(t, os.WriteFile(path, config, 0600))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--port=22"}, "[::1]:22"},
		{[]string{"-ip", "127.0.0.1"}, "127.0.0.1:2200"},
		{[]string{"-ip", "0.0.0.0,::", "-port", "2244"}, "0.0.0.0:2244, [::]:2244"},
		{[]string{"-ip", "127.0.0.1", "-ip", "::1"}, "127.0.0.1:2200, [::1]:2200"},
	} {
		s, err = LoadServer(d, tc.args...)
		must(t, err)
		if s.Addresses() != tc.want || s.KeyUser != "test" {
			t.Fatalf("%v: got %+v", tc.args, s.ServerOptions)
		}
	}
	for _, args := range [][]string{{"-port", "0"}, {"-port", "65536"}, {"-ip", "abc"}, {"-ip", ""}, {"unexpected"}} {
		if _, err := LoadServer(d, args...); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	if !bytes.Equal(config, file(t, path)) {
		t.Fatal("existing config overwritten")
	}
}

func TestKeyOnlyBootstrap(t *testing.T) {
	d := folder(t)
	s, err := LoadServer(d)
	must(t, err)
	if cfg := s.sshConfig(); cfg.NoClientAuth || cfg.PasswordCallback != nil || cfg.PublicKeyCallback == nil {
		t.Fatal("expected public-key authentication only")
	}
	c := freshClient(t)
	addr := start(t, s, "unused", "127.0.0.1")
	setTarget(t, c, addr)
	c.ask = once
	check := func(want bool) {
		t.Helper()
		conn, err := ssh.Dial("tcp", addr, c.sshConfig())
		if err == nil {
			conn.Close()
		}
		if (err == nil) != want || (!want && !strings.Contains(err.Error(), "unable to authenticate")) {
			t.Fatalf("expected login=%t, got %v", want, err)
		}
	}
	check(false)
	path := filepath.Join(d, "authorized_keys")
	must(t, os.WriteFile(path, ssh.MarshalAuthorizedKey(c.signer.PublicKey()), 0600))
	check(true)
	must(t, os.WriteFile(path, nil, 0600))
	check(false)
	must(t, os.Remove(path))
	check(false)
	if _, err := os.Stat(filepath.Join(d, UserFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("password store not optional")
	}
}

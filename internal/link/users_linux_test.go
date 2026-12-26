package link

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestUsers(t *testing.T) {
	d := folder(t)
	u, err := LoadUsers(d)
	must(t, err)
	pass := []byte("local-test-only-password")
	if u.Set("alice", []byte("short")) == nil || u.Set("bob", bytes.Repeat([]byte{'a'}, 73)) == nil {
		t.Fatal("invalid password accepted")
	}
	must(t, u.Set("alice", pass))
	must(t, u.Set("bob", pass))
	must(t, u.Save(d))
	u, err = LoadUsers(d)
	must(t, err)
	cost, err := bcrypt.Cost([]byte(u["alice"]))
	must(t, err)
	if cost != 12 || u["alice"] == u["bob"] || bytes.Contains(file(t, filepath.Join(d, UserFile)), pass) {
		t.Fatal("bad credential storage")
	}
	must(t, u.Set("bob", []byte("another-local-test-password")))
	delete(u, "alice")
	must(t, u.Save(d))
	u, err = LoadUsers(d)
	must(t, err)
	if len(u) != 1 || u.Check("bob", pass) || u.Check("alice", pass) || !u.Check("bob", []byte("another-local-test-password")) {
		t.Fatal("update failed")
	}
	must(t, os.WriteFile(filepath.Join(d, UserFile), []byte(`{"bob":"plaintext"}`), 0600))
	if _, err := LoadUsers(d); err == nil {
		t.Fatal("malformed hash accepted")
	}
}

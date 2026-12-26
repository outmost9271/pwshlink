package link

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func file(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	must(t, e)
	return b
}
func folder(t *testing.T) string { return filepath.Join(t.TempDir(), ServerFolder) }
func freshClient(t *testing.T) *Client {
	t.Helper()
	return clientWithKey(t, folder(t))
}
func clientWithKey(t *testing.T, dir string) *Client {
	t.Helper()
	must(t, PrivateDir(dir))
	_, err := keyPair(filepath.Join(dir, "id_ed25519")) // explicit test fixture
	must(t, err)
	c, err := LoadClient(dir, []string{"-s", "win", "powershell"}, nil)
	must(t, err)
	if c.signer == nil {
		t.Fatal("existing key not loaded")
	}
	return c
}
func serverFor(t *testing.T, c *Client) *Server {
	t.Helper()
	d := folder(t)
	must(t, PrivateDir(d))
	key := ssh.MarshalAuthorizedKey(c.signer.PublicKey())
	must(t, writeNew(filepath.Join(d, "authorized_keys"), append([]byte("# comment\r\n\r\n"), key...)))
	s, err := LoadServer(d)
	must(t, err)
	return s
}

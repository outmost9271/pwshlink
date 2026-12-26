//go:build bundled

package bundle

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"

	"github.com/outmost9271/pwshlink/internal/link"
)

//go:embed assets/powershell-7.6.11-linux-x64.tar.gz
var linux []byte

const linuxHash = "8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798"

//go:embed assets/ssh-linux-amd64
var transport []byte

// Install atomically so concurrent pwsh invocations cannot observe a partial runtime.
func ClientDir() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	base := filepath.Join(cache, "pwsh-link")
	if err := link.PrivateDir(base); err != nil {
		return "", err
	}
	h := sha256.Sum256(transport)
	dir := filepath.Join(base, fmt.Sprintf("%s-%x", linuxHash[:12], h[:8]))
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		tmp, err := os.MkdirTemp(base, "unpack-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmp)
		if err := unpack(tmp, linux, linuxHash, false); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(tmp, "ssh"), transport, 0700); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, dir); err != nil {
			if _, e := os.Stat(dir); e != nil {
				return "", err
			}
		}
	} else if err != nil {
		return "", err
	}
	if err := link.PrivateDir(dir); err != nil {
		return "", err
	}
	for _, file := range []string{"ssh", "pwsh"} {
		f := filepath.Join(dir, file)
		st, err := os.Lstat(f)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 {
			return "", fmt.Errorf("运行时缓存异常，请清除此目录后重试：%s", dir)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "ssh"))
	if err != nil || sha256.Sum256(b) != h {
		return "", fmt.Errorf("内置 SSH 缓存校验失败：%s", dir)
	}
	return dir, nil
}

package link

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func PrivateDir(dir string) error {
	if !filepath.IsAbs(dir) || strings.Contains(dir, ":") {
		return fmt.Errorf("需要不含冒号的绝对路径：%s", dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("目录必须仅限当前用户访问，且不能是符号链接：%s", dir)
	}
	return nil
}
func protect(seed []byte) ([]byte, error)   { return seed, nil }
func unprotect(seed []byte) ([]byte, error) { return seed, nil }

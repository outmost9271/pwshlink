//go:build bundled

// Package bundle contains only official, hash-pinned PowerShell distributions
// and the private Linux SSH transport. Archives are never fetched at startup.
package bundle

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

//go:embed assets/licenses/*.txt
var licenses embed.FS

func unpack(dir string, archive []byte, digest string, isZip bool) error {
	if fmt.Sprintf("%x", sha256.Sum256(archive)) != digest {
		return fmt.Errorf("PowerShell 压缩包校验失败")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	write := func(name string, r io.Reader) error {
		name = filepath.FromSlash(name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("无效文件名：%s", name)
		}
		if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if name == "pwsh" || name == "pwsh.exe" {
			mode = 0700
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, werr := io.Copy(f, r)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	if isZip {
		z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return err
		}
		for _, f := range z.File {
			if f.FileInfo().IsDir() {
				continue
			}
			if !f.Mode().IsRegular() {
				return fmt.Errorf("拒绝特殊文件：%s", f.Name)
			}
			r, err := f.Open()
			if err != nil {
				return err
			}
			err = write(f.Name, r)
			r.Close()
			if err != nil {
				return err
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return err
		}
		defer gz.Close()
		t := tar.NewReader(gz)
		for {
			h, err := t.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if h.Typeflag == tar.TypeDir {
				continue
			}
			if h.Typeflag != tar.TypeReg {
				return fmt.Errorf("拒绝特殊文件：%s", h.Name)
			}
			if err := write(h.Name, t); err != nil {
				return err
			}
		}
	}
	files, err := licenses.ReadDir("assets/licenses")
	if err != nil {
		return err
	}
	for _, f := range files {
		name := "licenses/" + f.Name()
		data, err := licenses.ReadFile("assets/" + name)
		if err != nil {
			return err
		}
		if err := write(name, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

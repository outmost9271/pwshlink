//go:build bundled

// Foreground SSH endpoint for the native PowerShell subsystem. No service installation.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/outmost9271/pwshlink/internal/bundle"
	"github.com/outmost9271/pwshlink/internal/link"
)

// Never extract an elevated runtime to a directory writable by non-elevated processes.
func runtimeDir(admin bool) (string, error) {
	if !admin {
		return os.MkdirTemp("", "PwshLink-run-")
	}
	parent, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	dir := filepath.Join(parent, fmt.Sprintf("PwshLink-run-%x", nonce))
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return dir, windows.CreateDirectory(path, &sa)
}

func run() error {
	base, err := filepath.Abs(link.ServerFolder)
	if err != nil {
		return err
	}
	log.Println("PwshLink · PowerShell 7.6.11 · 配置目录：", base)
	s, err := link.LoadServer(base, os.Args[1:]...)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	admin := windows.GetCurrentProcessToken().IsElevated()
	log.Printf("运行身份：%s（管理员：%t）；登录方式：%s", u.Username, admin, s.Methods())
	log.Println("服务端指纹：", ssh.FingerprintSHA256(s.Host.PublicKey()))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ls, err := s.Listen()
	if err != nil {
		return err
	}
	defer ls.Close()
	dir, err := runtimeDir(admin)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("请检查临时目录 %s：%v", dir, err)
		}
	}()
	if err := bundle.ExtractServer(dir); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	return s.Serve(ctx, ls, filepath.Join(dir, "pwsh.exe"))
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

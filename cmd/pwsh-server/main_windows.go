//go:build bundled

// Foreground SSH endpoint for the native PowerShell subsystem. No service installation.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/outmost9271/pwshlink/internal/bundle"
	"github.com/outmost9271/pwshlink/internal/link"
	"github.com/outmost9271/pwshlink/internal/rundir"
)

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
	runDir, err := rundir.New(admin)
	if err != nil {
		return err
	}
	dir := runDir.Path()
	defer func() {
		if err := runDir.Close(); err != nil {
			log.Printf("清理运行时目录 %s 失败：%v", dir, err)
		}
	}()
	log.Println("运行时目录：", dir)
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

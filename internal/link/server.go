package link

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Listeners []net.Listener

func (ls Listeners) Close() {
	for _, ln := range ls {
		_ = ln.Close()
	}
}

// Use distinct IPv4 and IPv6 sockets: do not depend on the OS dual-stack default.
func (s *Server) Listen() (Listeners, error) {
	var ls Listeners
	for _, ip := range s.ListenIPs {
		network := "tcp6"
		if net.ParseIP(ip).To4() != nil {
			network = "tcp4"
		}
		addr := address(ip, s.Port)
		ln, err := net.Listen(network, addr)
		if err != nil {
			ls.Close()
			return nil, fmt.Errorf("无法监听 %s，请检查 IP 或端口占用：%w", addr, err)
		}
		ls = append(ls, ln)
	}
	return ls, nil
}

func (s *Server) Serve(ctx context.Context, ls Listeners, pwsh string) error {
	cfg := s.sshConfig()
	ctx, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup
	slots := make(chan struct{}, 4)
	failed := make(chan error, len(ls))
	for _, ln := range ls {
		group.Go(func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					failed <- err
					return
				}
				if !isLocal(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()) {
					conn.Close()
					continue
				}
				select {
				case slots <- struct{}{}:
					group.Go(func() {
						defer func() { <-slots }()
						if err := serveConn(ctx, conn, cfg, pwsh); err != nil && ctx.Err() == nil {
							log.Print(err)
						}
					})
				default:
					conn.Close()
				}
			}
		})
	}
	log.Printf("已就绪：%s（仅内网和本机）。Ctrl+C 停止。", s.Addresses())
	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	cancel()
	ls.Close()
	group.Wait()
	return err
}

func serveConn(ctx context.Context, conn net.Conn, cfg *ssh.ServerConfig, pwsh string) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	s, channels, global, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return fmt.Errorf("SSH 认证或握手失败：%w", err)
	}
	defer s.Close()
	go ssh.DiscardRequests(global)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = s.Wait(); cancel() }()
	incoming, ok := <-channels
	if !ok {
		return io.EOF
	}
	if incoming.ChannelType() != "session" {
		return incoming.Reject(ssh.Prohibited, "Only the PowerShell subsystem is enabled")
	}
	ch, requests, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer ch.Close()
	go func() {
		for extra := range channels {
			_ = extra.Reject(ssh.Prohibited, "One session per connection")
		}
	}()
	for req := range requests {
		var sub struct{ Name string }
		if req.Type != "subsystem" || ssh.Unmarshal(req.Payload, &sub) != nil || sub.Name != "powershell" {
			_ = req.Reply(false, nil)
			continue
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return err
		}
		go ssh.DiscardRequests(requests)
		return runEndpoint(ctx, ch, req, pwsh)
	}
	return io.EOF
}

func runEndpoint(parent context.Context, ch ssh.Channel, req *ssh.Request, pwsh string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// No command or argument is read from the network. Microsoft's PSRP host
	// owns the channel from this point on and runs with the launching user's rights.
	cmd := exec.CommandContext(ctx, pwsh, "-NoLogo", "-NoProfile", "-sshs")
	cmd.Dir = filepath.Dir(pwsh)
	cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
	cmd.WaitDelay = 3 * time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = req.Reply(false, nil)
		return err
	}
	cleanup, err := trackProcess(cmd)
	if err != nil {
		_ = req.Reply(false, nil)
		cancel()
		_ = cmd.Wait()
		return err
	}
	defer cleanup()
	if err := req.Reply(true, nil); err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	log.Println("已建立 PowerShell 会话")
	go func() { _, _ = io.Copy(in, ch); in.Close() }()
	err = cmd.Wait()
	code := uint32(0)
	if err != nil {
		code = 1
	}
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	log.Println("PowerShell 会话已结束")
	if ctx.Err() != nil {
		return nil
	}
	return err
}

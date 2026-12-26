package link

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Use unprivileged ephemeral ports, loopback only and a real SSH transport.
func start(t *testing.T, s *Server, pwsh string, ip string) string {
	t.Helper()
	s.ListenIPs = []string{ip}
	s.Port = 0
	ls, err := s.Listen()
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ls, pwsh) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(6 * time.Second):
			t.Error("server did not exit")
		}
	})
	return ls[0].Addr().String()
}
func setTarget(t *testing.T, c *Client, addr string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	must(t, err)
	c.Host = host
	c.Port, err = strconv.Atoi(port)
	must(t, err)
}
func once(_ string, secret bool) (string, error) {
	if secret {
		return "", errors.New("unexpected password prompt")
	}
	return "1", nil
}

func TestBothFamilies(t *testing.T) {
	c := freshClient(t)
	s := serverFor(t, c)
	s.ListenIPs = []string{"127.0.0.1", "::1"}
	s.Port = 0
	ls, err := s.Listen()
	must(t, err)
	defer ls.Close()
	if len(ls) != 2 {
		t.Fatal("missing listener")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ls, "unused") }()
	for _, ln := range ls {
		addr := ln.Addr().String()
		setTarget(t, c, addr)
		c.ask = once
		conn, err := ssh.Dial("tcp", addr, c.sshConfig())
		must(t, err)
		conn.Close()
	}
	cancel()
	must(t, <-done)
}

func TestAuthAndRequests(t *testing.T) {
	c := freshClient(t)
	s := serverFor(t, c)
	pass := "only-in-the-local-test"
	must(t, s.users.Set("bob", []byte(pass)))
	addr := start(t, s, "unused", "127.0.0.1")
	setTarget(t, c, addr)
	c.ask = once
	conn, err := ssh.Dial("tcp", addr, c.sshConfig())
	must(t, err)
	sess, err := conn.NewSession()
	must(t, err)
	if sess.RequestSubsystem("sftp") == nil || sess.Shell() == nil || sess.Start("unused") == nil {
		t.Fatal("unexpected SSH capability")
	}
	sess.Close()
	conn.Close()
	other := freshClient(t)
	setTarget(t, other, addr)
	other.ask = once
	if conn, err := ssh.Dial("tcp", addr, other.sshConfig()); err == nil {
		conn.Close()
		t.Fatal("unlisted key accepted")
	}
	other.Username = "bob"
	password := pass
	other.ask = func(_ string, secret bool) (string, error) {
		if secret {
			return password, nil
		}
		return "1", nil
	}
	conn, err = ssh.Dial("tcp", addr, other.sshConfig())
	must(t, err)
	conn.Close()
	password = "incorrect-local-test"
	if conn, err := ssh.Dial("tcp", addr, other.sshConfig()); err == nil {
		conn.Close()
		t.Fatal("wrong password accepted")
	}
}

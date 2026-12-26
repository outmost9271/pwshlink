package link

import (
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

func (c *Client) sshConfig() *ssh.ClientConfig {
	var auth []ssh.AuthMethod
	if c.signer != nil {
		auth = append(auth, ssh.PublicKeys(c.signer))
	}
	auth = append(auth, ssh.PasswordCallback(func() (string, error) {
		if c.ask == nil {
			return "", fmt.Errorf("需要密码，请在交互终端连接或配置密钥登录")
		}
		return c.ask(fmt.Sprintf("%s@%s 的 PwshLink 密码：", c.Username, c.Host), true)
	}))
	return &ssh.ClientConfig{
		User:            c.Username,
		Auth:            auth,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { return c.verify(k) },
	}
}

func (c *Client) Connect(stdin io.Reader, stdout, stderr io.Writer) error {
	addr := address(c.Host, c.Port)
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	s, chs, reqs, err := ssh.NewClientConn(conn, addr, c.sshConfig())
	if err != nil {
		return err
	}
	client := ssh.NewClient(s, chs, reqs)
	defer client.Close()
	ch, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		return err
	}
	defer ch.Close()
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"powershell"}))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("服务端拒绝 PowerShell 子系统")
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	go func() { _, _ = io.Copy(ch, stdin); _ = ch.CloseWrite() }()
	drained := make(chan error, 2)
	go func() { _, err := io.Copy(stdout, ch); drained <- err }()
	go func() { _, err := io.Copy(stderr, ch.Stderr()); drained <- err }()
	var status struct{ Code uint32 }
	exited := false
	for req := range requests {
		if req.Type == "exit-status" && ssh.Unmarshal(req.Payload, &status) == nil {
			exited = true
		} else {
			_ = req.Reply(false, nil)
		}
	}
	for range 2 {
		if err := <-drained; err != nil {
			return err
		}
	}
	if !exited {
		return fmt.Errorf("会话意外中断")
	}
	if status.Code != 0 {
		return fmt.Errorf("PowerShell 退出码：%d", status.Code)
	}
	return nil
}

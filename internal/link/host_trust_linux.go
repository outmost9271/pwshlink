package link

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// PowerShell owns the helper's standard streams. Never mix prompts with PSRP.
type Prompt func(message string, secret bool) (string, error)

func TerminalPrompt(message string, secret bool) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("请先在交互终端中连接")
	}
	defer tty.Close()
	return promptTTY(tty, message, secret, time.Minute)
}

// PSReadLine may leave ICRNL and ECHO off. The SSH child also inherits a
// suppressed SIGINT. Read CR/LF and Ctrl+C as keys, then give the terminal back.
func promptTTY(tty *os.File, message string, secret bool, timeout time.Duration) (string, error) {
	fd := int(tty.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	if err := tty.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(tty, strings.ReplaceAll(message, "\n", "\r\n")); err != nil {
		return "", err
	}
	console := term.NewTerminal(tty, "")
	var answer string
	if secret {
		answer, err = console.ReadPassword("")
	} else {
		answer, err = console.ReadLine()
		answer = strings.TrimSpace(answer)
	}
	if err != nil {
		fmt.Fprint(tty, "\r\n")
		switch {
		case errors.Is(err, io.EOF):
			return "", errors.New("输入已取消")
		case errors.Is(err, os.ErrDeadlineExceeded):
			return "", errors.New("输入超时，已取消连接")
		default:
			return "", err
		}
	}
	return answer, nil
}

func checkPin(data []byte, addr, fp string) (bool, error) {
	found := false
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 2 || !strings.HasPrefix(f[1], "SHA256:") {
			return false, fmt.Errorf("known_hosts.sha256 第 %d 行格式错误", i+1)
		}
		h, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(f[1], "SHA256:"))
		if err != nil || len(h) != 32 {
			return false, fmt.Errorf("known_hosts.sha256 第 %d 行指纹无效", i+1)
		}
		if f[0] != addr {
			continue
		}
		if f[1] != fp {
			return false, fmt.Errorf("%s 的主机指纹已变化，拒绝连接。已保存 %s，收到 %s；请先在服务端核实", addr, f[1], fp)
		}
		found = true
	}
	return found, nil
}

func (c *Client) verify(key ssh.PublicKey) error {
	if cert, ok := key.(*ssh.Certificate); ok {
		if cert.CertType != ssh.HostCert {
			return errors.New("不是主机证书")
		}
		if err := new(ssh.CertChecker).CheckCert(c.Host, cert); err != nil {
			return err
		}
	}
	fp := ssh.FingerprintSHA256(key)
	addr := address(c.Host, c.Port)
	name := filepath.Join(c.dir, "known_hosts.sha256")
	data, err := readFile(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if matched, err := checkPin(data, addr, fp); matched || err != nil {
		return err
	}
	if c.ask == nil {
		return fmt.Errorf("尚未信任 %s（%s），请先在交互终端连接", addr, fp)
	}
	choice, err := c.ask(fmt.Sprintf("\n%s 的主机指纹：%s\n核对指纹后输入数字并回车（Ctrl+C 取消）：[1] 仅本次信任 / [2] 永久信任 / [回车] 拒绝：", addr, fp), false)
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		return nil
	case "2":
		// Serialize updates and recheck after another session might have pinned the host.
		f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			return err
		}
		data, err := readFile(name)
		if err != nil {
			return err
		}
		if found, err := checkPin(data, addr, fp); found || err != nil {
			return err
		}
		prefix := ""
		if len(data) > 0 && !bytes.HasSuffix(data, []byte{'\n'}) {
			prefix = "\n"
		}
		_, err = fmt.Fprintf(f, "%s%s %s\n", prefix, addr, fp)
		return err
	default:
		return errors.New("未信任服务端，已取消")
	}
}

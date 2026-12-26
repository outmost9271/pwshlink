// Package link provides the SSH transport for native PowerShell remoting.
package link

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/crypto/ssh"
)

const (
	ServerFolder = "pwsh-server"
	ClientFolder = "pwsh-client"
	defaultIP    = "127.0.0.1"
	defaultPort  = 22
	defaultUser  = "pwshlink"
)

func address(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }

func isLocal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

func validate(ip string, port int, user string, listener bool) error {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4In6() || (!isLocal(a) && !(listener && a.IsUnspecified())) {
		return fmt.Errorf("无效的内网 IPv4 / IPv6 地址：%q", ip)
	}
	if port < 1 || port > 65535 {
		return errors.New("端口必须在 1 到 65535 之间")
	}
	if !loginName.MatchString(user) {
		return errors.New("登录名无效")
	}
	return nil
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// Never replace an existing key or silently fall back to defaults on malformed input.
func readFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, fmt.Errorf("不是有效的普通文件：%s", path)
	}
	return os.ReadFile(path)
}

func configFile(dir string, defaults any) error {
	if err := PrivateDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.json")
	data, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		data, err = json.MarshalIndent(defaults, "", "  ")
		if err != nil {
			return err
		}
		return writeNew(path, append(data, '\n'))
	}
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 || data[0] != '{' {
		return fmt.Errorf("配置应为 JSON 对象：%s", path)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(defaults); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return fmt.Errorf("配置末尾包含多余内容：%s", path)
	}
	return nil
}

func publicKey(line []byte) (ssh.PublicKey, error) {
	k, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil || len(options) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("需要一行不含附加选项的 OpenSSH 公钥")
	}
	return k, nil
}

// Generated private keys are protected by DPAPI on Windows and mode 0600 on Linux.
// Existing OpenSSH private keys are accepted; a lost private key is not replaced.
func keyPair(name string) (ssh.Signer, error) {
	pub, err := readFile(name + ".pub")
	missingPub := errors.Is(err, os.ErrNotExist)
	if err != nil && !missingPub {
		return nil, err
	}
	data, err := readFile(name)
	if errors.Is(err, os.ErrNotExist) && missingPub {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "PwshLink")
		if err != nil {
			return nil, err
		}
		data = pem.EncodeToMemory(block)
		stored, err := protect(data)
		if err != nil {
			return nil, err
		}
		if err := writeNew(name, stored); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		data, err = unprotect(data)
		if err != nil {
			return nil, fmt.Errorf("无法解密 %s: %w", name, err)
		}
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("私钥 %s: %w", name, err)
	}
	if missingPub {
		err = writeNew(name+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()))
		if err != nil {
			return nil, err
		}
	} else {
		key, err := publicKey(pub)
		if err != nil || !bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
			return nil, fmt.Errorf("无效或不匹配的公钥：%s.pub", name)
		}
	}
	return signer, nil
}

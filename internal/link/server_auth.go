package link

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

type ServerOptions struct {
	ListenIPs []string `json:"listen_ips"`
	Port      int      `json:"port"`
	KeyUser   string   `json:"key_user"`
}

func (o ServerOptions) Addresses() string {
	var addrs []string
	for _, ip := range o.ListenIPs {
		addrs = append(addrs, address(ip, o.Port))
	}
	return strings.Join(addrs, ", ")
}

type Server struct {
	ServerOptions
	Host            ssh.Signer
	keyFile         string
	initialKeyCount int
	users           Users
}

func loadHost(dir string) (ssh.Signer, error) {
	path := filepath.Join(dir, "host_key")
	host, err := keyPair(path)
	if err != nil {
		return nil, err
	}
	data, err := readFile(path + "-cert.pub")
	if errors.Is(err, os.ErrNotExist) {
		return host, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := publicKey(data)
	if err != nil {
		return nil, err
	}
	cert, ok := key.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.HostCert || len(cert.ValidPrincipals) == 0 {
		return nil, errors.New("host_key-cert.pub 不是有效的 SSH 主机证书")
	}
	// Check the signature and lifetime here. The client checks its actual target principal.
	if err := new(ssh.CertChecker).CheckCert(cert.ValidPrincipals[0], cert); err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, host)
}

func authorizedKeys(path string) (map[string]bool, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]bool)
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	for n, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		// Never discard OpenSSH key restrictions we do not implement.
		key, err := publicKey(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
		}
		if _, ok := key.(*ssh.Certificate); ok {
			return nil, fmt.Errorf("%s:%d: 请填客户端公钥而非证书", path, n+1)
		}
		keys[string(key.Marshal())] = true
	}
	return keys, nil
}

func LoadServer(dir string, args ...string) (*Server, error) {
	flags := flag.NewFlagSet("pwsh-server.exe", flag.ContinueOnError)
	var ips []string
	flags.Func("ip", "监听 IPv4 或 IPv6 地址；多个地址可用逗号分隔或重复指定 -ip", func(value string) error {
		for _, ip := range strings.Split(value, ",") {
			ips = append(ips, strings.TrimSpace(ip))
		}
		return nil
	})
	port := flags.Int("port", defaultPort, "监听端口（1–65535）")
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	if flags.NArg() != 0 {
		return nil, fmt.Errorf("不支持的位置参数：%q", flags.Arg(0))
	}
	o := ServerOptions{[]string{"0.0.0.0", "::"}, defaultPort, defaultUser}
	if err := configFile(dir, &o); err != nil {
		return nil, err
	}
	// Override only explicitly supplied values; never persist invocation flags.
	if len(ips) > 0 {
		o.ListenIPs = ips
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			o.Port = *port
		}
	})
	if len(o.ListenIPs) == 0 {
		return nil, errors.New("listen_ips 不能为空")
	}
	for _, ip := range o.ListenIPs {
		if err := validate(ip, o.Port, o.KeyUser, true); err != nil {
			return nil, err
		}
	}
	host, err := loadHost(dir)
	if err != nil {
		return nil, err
	}
	keyFile := filepath.Join(dir, "authorized_keys")
	keys, err := authorizedKeys(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		err = writeNew(keyFile, nil)
	}
	if err != nil {
		return nil, err
	}
	users, err := LoadUsers(dir)
	if err != nil {
		return nil, err
	}
	return &Server{ServerOptions: o, Host: host, keyFile: keyFile, initialKeyCount: len(keys), users: users}, nil
}

func (s *Server) Methods() string {
	if len(s.users) == 0 {
		if s.initialKeyCount == 0 {
			return fmt.Sprintf("等待公钥授权。将客户端 .pub 内容追加至 %s 即可，无需重启", s.keyFile)
		}
		return "仅公钥"
	}
	return "公钥或密码"
}

func (s *Server) sshConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{MaxAuthTries: 3}
	denied := errors.New("登录失败")
	// An empty list keeps the server available for setup, never for anonymous login.
	// Read on authentication so a removed key cannot be reused on a new connection.
	cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != s.KeyUser {
			return nil, denied
		}
		keys, err := authorizedKeys(s.keyFile)
		if err != nil || !keys[string(k.Marshal())] {
			return nil, denied
		}
		return &ssh.Permissions{}, nil
	}
	if len(s.users) > 0 {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if !s.users.Check(c.User(), p) {
				return nil, denied
			}
			return &ssh.Permissions{}, nil
		}
	}
	cfg.AddHostKey(s.Host)
	return cfg
}

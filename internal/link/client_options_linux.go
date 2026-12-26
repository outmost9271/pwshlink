package link

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/crypto/ssh"
)

type Client struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	KeyFile  string `json:"key_file"`
	dir      string
	signer   ssh.Signer
	ask      Prompt
}

// PowerShell calls its private ssh executable with [-i key] [-l user] [-p port] -s host powershell.
func LoadClient(dir string, args []string, prompt Prompt) (*Client, error) {
	c := &Client{Host: defaultIP, Port: defaultPort, Username: defaultUser, dir: dir, ask: prompt}
	if err := configFile(dir, c); err != nil {
		return nil, err
	}
	file := ""
	if args != nil {
		for len(args) > 3 {
			k, v := args[0], args[1]
			switch k {
			case "-p":
				p, err := strconv.Atoi(v)
				if err != nil {
					return nil, err
				}
				c.Port = p
			case "-l":
				c.Username = v
			case "-i":
				if v == "" {
					return nil, errors.New("私钥路径不能为空")
				}
				file = v
			default:
				return nil, fmt.Errorf("不支持 SSH 参数 %q", k)
			}
			args = args[2:]
		}
		if len(args) != 3 || args[0] != "-s" || args[2] != "powershell" {
			return nil, errors.New("本程序仅为 PowerShell 远程会话提供传输")
		}
		if args[1] != "win" {
			c.Host = args[1]
		}
	}
	if err := validate(c.Host, c.Port, c.Username, false); err != nil {
		return nil, err
	}
	// Startup only prepares the config. Never create key material on the client.
	if args == nil {
		return c, nil
	}
	// CLI paths are relative to the launch directory; config paths to config.json.
	useDefault := file == "" && c.KeyFile == ""
	base := os.Getenv("PWSHLINK_LAUNCH_DIR")
	if !filepath.IsAbs(base) {
		base = filepath.Dir(dir)
	}
	if file == "" {
		base, file = dir, c.KeyFile
		if useDefault {
			file = "id_ed25519"
		}
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(base, file)
	}
	c.KeyFile = file
	data, err := readFile(file)
	if useDefault && errors.Is(err, os.ErrNotExist) {
		return c, nil // Password-only login.
	}
	if err != nil {
		return nil, err
	}
	c.signer, err = ssh.ParsePrivateKey(data)
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) && prompt != nil {
		pass, e := prompt("本地私钥口令：", true)
		if e != nil {
			return nil, e
		}
		c.signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(pass))
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Local-only account editor. It has no network listener or PowerShell runtime.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"

	"github.com/outmost9271/pwshlink/internal/link"
)

func line(in *bufio.Reader, label string) (string, error) {
	fmt.Print(label)
	s, err := in.ReadString('\n')
	return strings.TrimSpace(s), err
}

func setPassword(users link.Users, name string) error {
	fmt.Print("设置独立密码（12–72 字节，不回显）：")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	defer clear(password)
	if err != nil {
		return err
	}
	fmt.Print("再次输入：")
	confirm, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	defer clear(confirm)
	if err != nil {
		return err
	}
	if !bytes.Equal(password, confirm) {
		return errors.New("两次密码不一致，未修改")
	}
	return users.Set(name, password)
}

func run(in *bufio.Reader) error {
	dir, err := filepath.Abs(link.ServerFolder)
	if err != nil {
		return err
	}
	fmt.Println("PwshLink 独立账号（不是 Windows 账户）：", filepath.Join(dir, link.UserFile))
	for {
		u, err := link.LoadUsers(dir)
		if err != nil {
			return err
		}
		fmt.Println("当前账号：", slices.Sorted(maps.Keys(u)))
		action, err := line(in, "[1] 新建  [2] 改密码  [3] 删除  [回车] 退出：")
		if err != nil {
			return err
		}
		if action == "" {
			return nil
		}
		if action != "1" && action != "2" && action != "3" {
			continue
		}
		name, err := line(in, "账号：")
		if err != nil {
			return err
		}
		_, exists := u[name]
		if action == "1" && exists {
			fmt.Println("账号已存在。")
			continue
		}
		if action != "1" && !exists {
			fmt.Println("账号不存在。")
			continue
		}
		if action == "3" {
			answer, err := line(in, "输入 Y 确认删除此密码账号：")
			if err != nil {
				return err
			}
			if !strings.EqualFold(answer, "Y") {
				continue
			}
			delete(u, name)
		} else if err := setPassword(u, name); err != nil {
			fmt.Println(err)
			continue
		}
		if err := u.Save(dir); err != nil {
			return err
		}
		fmt.Println("已保存。若服务端已启动，请重启服务端生效。")
	}
}
func main() {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "请在本地终端中管理账号。")
		os.Exit(1)
	}
	in := bufio.NewReader(os.Stdin)
	if err := run(in); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

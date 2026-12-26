package link

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/crypto/bcrypt"
)

// These are application accounts, never Windows credentials or OS impersonation.
const UserFile = "users.json"
const passwordCost = 12

type Users map[string]string

var loginName = regexp.MustCompile(`^[\p{L}\p{N}_.@-]{1,64}$`)

func LoadUsers(dir string) (Users, error) {
	if err := PrivateDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, UserFile)
	data, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// Only the account editor creates a password store, on the first save.
		return Users{}, nil
	}
	if err != nil {
		return nil, err
	}
	var users Users
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &users); err != nil || users == nil {
		return nil, fmt.Errorf("无效的账号文件：%s", path)
	}
	for name, hash := range users {
		cost, err := bcrypt.Cost([]byte(hash))
		if !loginName.MatchString(name) || len(hash) != 60 || err != nil || cost < passwordCost || cost > 14 {
			return nil, fmt.Errorf("%s 中有无效的登录名或密码哈希", path)
		}
	}
	return users, nil
}

func (u Users) Set(name string, password []byte) error {
	if !loginName.MatchString(name) {
		return errors.New("账号限 1–64 个字母、数字或 _ . @ -")
	}
	if len(password) < 12 || len(password) > 72 || len(bytes.TrimSpace(password)) == 0 {
		return errors.New("密码需为 12–72 字节，不能全为空白")
	}
	hash, err := bcrypt.GenerateFromPassword(password, passwordCost)
	if err != nil {
		return err
	}
	u[name] = string(hash)
	return nil
}

func (u Users) Check(name string, password []byte) bool {
	if len(password) == 0 || len(password) > 72 || len(u) == 0 {
		return false
	}
	hash, exists := u[name]
	// Spend the same bcrypt work for an unknown login name.
	if !exists {
		for _, h := range u {
			hash = h
			break
		}
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), password) == nil && exists
}

// Publish a complete file, never truncate the live credential store in place.
func (u Users) Save(dir string) error {
	data, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= 1<<20 {
		return errors.New("账号文件过大")
	}
	tmp, err := os.CreateTemp(dir, ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(data, '\n')); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, UserFile))
}

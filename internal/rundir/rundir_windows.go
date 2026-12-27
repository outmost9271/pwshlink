// Package rundir owns the per-instance Windows PowerShell runtime.
package rundir

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const marker = ".pwshlink-v1.lock"

var runName = regexp.MustCompile(`^PwshLink-run-[0-9a-f]{32}$`)

// Dir holds a non-inheritable exclusive lock even while the server is idle.
type Dir struct {
	base      string
	dir, lock windows.Handle
}

func (d *Dir) Path() string { return filepath.Join(d.base, "runtime") }

// New reclaims abandoned runtimes before creating a fresh private directory.
func New(admin bool) (*Dir, error) {
	parent, err := tempParent(admin)
	if err != nil {
		return nil, err
	}
	sd, err := runtimeSecurity(admin)
	if err != nil {
		return nil, err
	}
	return newIn(parent, sd)
}

func newIn(parent string, sd *windows.SECURITY_DESCRIPTOR) (*Dir, error) {
	reap(parent, sd)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	base := filepath.Join(parent, fmt.Sprintf("PwshLink-run-%x", nonce))
	path, err := windows.UTF16PtrFromString(base)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(path, &sa); err != nil {
		return nil, fmt.Errorf("创建临时目录 %s：%w", base, err)
	}
	d, err := acquire(base, sd, windows.CREATE_NEW)
	if err != nil {
		_ = os.Remove(base) // Never recurse into an unverified directory.
		return nil, fmt.Errorf("保护临时目录 %s：%w", base, err)
	}
	if err := os.Mkdir(d.Path(), 0700); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

func reap(parent string, sd *windows.SECURITY_DESCRIPTOR) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		log.Printf("无法检查运行时残留：%v", err)
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !runName.MatchString(e.Name()) {
			continue
		}
		base := filepath.Join(parent, e.Name())
		d, err := acquire(base, sd, windows.OPEN_EXISTING)
		if err != nil {
			// Busy, not ours, or an old/incomplete directory without a marker.
			continue
		}
		if err := d.Close(); err != nil {
			log.Printf("回收运行时目录 %s 失败：%v", base, err)
		}
	}
}

// CREATE_NEW publishes the marker and acquires its lock atomically. A reaper
// must never create the marker, even if it sees a directory mid-startup.
func acquire(base string, want *windows.SECURITY_DESCRIPTOR, disposition uint32) (*Dir, error) {
	dir, sd, err := openDirectory(base)
	if err != nil {
		return nil, err
	}
	if got := sd.String(); got == "" || got != want.String() {
		windows.CloseHandle(dir)
		return nil, fmt.Errorf("目录所有者或权限不符")
	}
	p, err := windows.UTF16PtrFromString(filepath.Join(base, marker))
	if err != nil {
		windows.CloseHandle(dir)
		return nil, err
	}
	lock, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil,
		disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		windows.CloseHandle(dir)
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(lock, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow != 0 {
		windows.CloseHandle(lock)
		windows.CloseHandle(dir)
		return nil, fmt.Errorf("无效的运行时锁文件")
	}
	return &Dir{base: base, dir: dir, lock: lock}, nil
}

// Close removes only the private payload. Preserve the marker on failure so
// the next startup can retry, e.g. after a delayed child process exit.
func (d *Dir) Close() error {
	if d.lock == 0 {
		return os.ErrClosed
	}
	err := os.RemoveAll(d.Path())
	if err == nil {
		// Delete the marker while still exclusive. Never let a concurrent
		// scan acquire it between unlocking and deleting it by name.
		deleteFile := byte(1)
		err = windows.SetFileInformationByHandle(d.lock, windows.FileDispositionInfo, &deleteFile, 1)
	}
	err = errors.Join(err, windows.CloseHandle(d.lock), windows.CloseHandle(d.dir))
	d.lock, d.dir = 0, 0
	if err != nil {
		return err
	}
	// Another scanner may briefly hold a directory handle while checking
	// the marker. Only retry removing the empty wrapper, never its contents.
	for delay := 5 * time.Millisecond; ; delay *= 2 {
		err = os.Remove(d.base)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || delay > 80*time.Millisecond {
			return err
		}
		time.Sleep(delay)
	}
}

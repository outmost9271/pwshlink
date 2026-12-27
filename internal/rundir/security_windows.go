package rundir

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func tempParent(admin bool) (string, error) {
	if !admin {
		return filepath.Abs(os.TempDir())
	}
	// Ignore user-controlled TMP, TEMP and WINDIR when elevated.
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", err
	}
	parent := filepath.Join(win, "Temp")
	h, sd, err := openDirectory(parent)
	if err != nil {
		return "", fmt.Errorf("无法检查系统临时目录 %s：%w", parent, err)
	}
	defer windows.CloseHandle(h)
	if !safeParent(sd) {
		return "", fmt.Errorf("系统临时目录权限不安全：%s", parent)
	}
	return parent, nil
}

// Windows Temp normally lets users create their own files and directories,
// but must not let them replace other users' directories or change its ACL.
func safeParent(sd *windows.SECURITY_DESCRIPTOR) bool {
	trusted := func(s *windows.SID) bool {
		return s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trusted(owner) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	const deleteChild = 0x40 // FILE_DELETE_CHILD
	const unsafeRights = deleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.FILE_WRITE_ATTRIBUTES | windows.GENERIC_ALL | windows.GENERIC_WRITE
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			(ace.Mask&unsafeRights != 0 && !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart)))) {
			return false
		}
	}
	return true
}

// Use an explicit protected DACL at creation, not a chmod after extraction.
func runtimeSecurity(admin bool) (*windows.SECURITY_DESCRIPTOR, error) {
	owner := "BA"
	if !admin {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return nil, err
		}
		owner = u.User.Sid.String()
	}
	return windows.SecurityDescriptorFromString("O:" + owner + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + owner + ")")
}

// Open the directory itself (not a junction) and prevent rename/deletion
// until its handle is closed. Read owner and DACL from the same handle.
func openDirectory(path string) (windows.Handle, *windows.SECURITY_DESCRIPTOR, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, nil, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		windows.CloseHandle(h)
		return 0, nil, fmt.Errorf("不是普通目录：%s", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		windows.CloseHandle(h)
		return 0, nil, err
	}
	return h, sd, nil
}

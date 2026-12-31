package tester

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Do not inherit a writable ACL from a redirected LOCALAPPDATA. Restrict
// the directory and all descendants to the current account at creation.
func cacheSecurityAttributes(flags string) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

func privateCacheDir(dir string) bool {
	sa, err := cacheSecurityAttributes("OICI")
	if err != nil {
		return false
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	if err = windows.CreateDirectory(path, sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return false
	}
	attr, err := windows.GetFileAttributes(path)
	if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	return privateCacheFile(f)
}

func privateCacheFile(f *os.File) bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	var flags byte
	if info.IsDir() {
		flags = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	if ace.Header.AceFlags != flags {
		return false
	}
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid)
}

// An elevated token can default to a group owner. Set the owner and
// protected DACL before any bytes are written, without an inheritance gap.
func writeCacheTemp(dir string, digest, image []byte) (string, error) {
	sa, err := cacheSecurityAttributes("")
	if err != nil {
		return "", fmt.Errorf("create private cache file: %w", err)
	}
	name := filepath.Join(dir, ".new-"+rand.Text())
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", fmt.Errorf("create private cache file: %w", err)
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", fmt.Errorf("create private cache file: %w", err)
	}
	tmp := os.NewFile(uintptr(h), name)
	writeErr := writeCacheImage(tmp, digest, image)
	return closedCacheImage(name, writeErr, tmp.Close())
}

// A concurrent cache reader can temporarily deny replacement. Retry only
// atomic renames, never remove the destination or change its permissions.
func publishCacheFile(from, to string) error {
	err := os.Rename(from, to)
	for _, delay := range []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 40 * time.Millisecond} {
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return err
		}
		time.Sleep(delay)
		err = os.Rename(from, to)
	}
	return err
}

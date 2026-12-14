// Package guarded provides exact-file approval and bounded native reads.
package guarded

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
)

const MaxPrefix = 4096

var ErrDenied = errors.New("guarded file access denied")

// ValidPath validates the spelling of a native absolute path without filesystem I/O.
func ValidPath(path string) bool {
	return validNativePath(path)
}

func validParts(parts []string) bool {
	if len(parts) == 0 || len(parts) > 64 {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func allowedName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(name, "id_") || strings.HasPrefix(name, "ssh_host_") ||
		strings.HasSuffix(name, ".pub") || strings.HasSuffix(name, ".pem") ||
		strings.HasSuffix(name, ".key") || strings.HasSuffix(name, ".ppk") {
		return false
	}
	switch name {
	case "authorized_keys", "authorized_keys2", "known_hosts", "known_hosts.old",
		"known_hosts2", "ssh_known_hosts", "ssh_known_hosts2", "sshrc", "rc":
		return false
	default:
		return true
	}
}

// Approval pins one file identity and its parent. Close releases the identity.
// The caller must obtain explicit consent and apply any session-specific resource
// and scope exclusions before calling Approve.
type Approval struct {
	mu     sync.Mutex
	path   string
	parent identity
	file   identity
	pin    nativeFile
	scope  *parent
}

// Approve records the identity using metadata access. It reads no file data.
func Approve(path string) (*Approval, error) {
	if !ValidPath(path) || !allowedName(path) {
		return nil, ErrDenied
	}
	path = filepath.Clean(path)
	scope, err := openParent(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	pin, id, err := scope.openFile(filepath.Base(path), false, identity{})
	if err != nil {
		scope.close()
		return nil, err
	}
	return &Approval{path: path, parent: scope.id, file: id, pin: pin, scope: scope}, nil
}

func (a *Approval) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pin == 0 {
		return nil
	}
	err := a.pin.close()
	a.pin = 0
	a.scope.close()
	a.scope = nil
	return err
}

// ReadPrefix reads at most limit bytes after revalidating the approved path,
// parent and file on native handles. A caller must classify and account for the
// result before admitting content.
func (a *Approval) ReadPrefix(path string, limit int) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pin == 0 || limit < 1 || limit > MaxPrefix || !ValidPath(path) || !allowedName(path) {
		return nil, ErrDenied
	}
	path = filepath.Clean(path)
	if !samePath(path, a.path) {
		return nil, ErrDenied
	}
	scope, err := openParent(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer scope.close()
	if scope.id != a.parent {
		return nil, ErrDenied
	}
	handle, _, err := scope.openFile(filepath.Base(path), true, a.file)
	if err != nil {
		return nil, err
	}
	defer handle.close()
	before, err := handle.snapshot()
	if err != nil || before.id != a.file {
		return nil, ErrDenied
	}
	prefix := make([]byte, limit)
	n, err := io.ReadFull(handle, prefix)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	after, err := handle.snapshot()
	if err != nil || after != before {
		return nil, ErrDenied
	}
	return prefix[:n:n], nil
}

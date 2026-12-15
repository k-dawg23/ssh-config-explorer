// Package guarded provides session authorisation and guarded configuration access.
package guarded

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
)

const MaxPrefix = 4096
const MaxPathDepth = 64

var ErrDenied = errors.New("guarded file access denied")

// ValidPath validates the spelling of a native absolute path without filesystem I/O.
func ValidPath(path string) bool {
	return validNativePath(path)
}

func validParts(parts []string) bool {
	if len(parts) == 0 || len(parts) > MaxPathDepth {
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

// approval pins one file identity and its parent for review. The session
// grants content permission separately. Close releases both native pins.
type approval struct {
	mu     sync.Mutex
	path   string
	parent identity
	file   identity
	pin    nativeFile
	scope  *parent
}

// pinFile records the identity using metadata access. It reads no file data.
func pinFile(path string) (*approval, error) {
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
		return nil, errors.Join(err, scope.close())
	}
	return &approval{path: path, parent: scope.id, file: id, pin: pin, scope: scope}, nil
}

func (a *approval) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pin == 0 {
		return nil
	}
	err := errors.Join(a.pin.close(), a.scope.close())
	a.pin = 0
	a.scope = nil
	return err
}

// verifiedParent requires the approval lock. Keep the returned parent live
// through the handle-relative open.
func (a *approval) verifiedParent(path string) (*parent, error) {
	if a.pin == 0 || !ValidPath(path) || !allowedName(path) {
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
	if scope.id != a.parent {
		return nil, errors.Join(ErrDenied, scope.close())
	}
	return scope, nil
}

func (a *approval) verify(path string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	scope, err := a.verifiedParent(path)
	if err != nil {
		return err
	}
	defer scope.close()
	file, id, err := scope.openFile(filepath.Base(path), false, identity{})
	if err != nil {
		return err
	}
	defer file.close()
	if id != a.file {
		return ErrDenied
	}
	return nil
}

// readPrefix reads at most limit bytes after revalidating the approved path,
// parent and file on native handles. Only tests use it before classification.
func (a *approval) readPrefix(path string, limit int) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if limit < 1 || limit > MaxPrefix {
		return nil, ErrDenied
	}
	scope, err := a.verifiedParent(path)
	if err != nil {
		return nil, err
	}
	defer scope.close()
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
		clear(prefix)
		return nil, err
	}
	after, err := handle.snapshot()
	if err != nil || after != before {
		clear(prefix)
		return nil, ErrDenied
	}
	return prefix[:n:n], nil
}

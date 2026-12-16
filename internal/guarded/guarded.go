// Package guarded provides session authorisation and guarded configuration access.
package guarded

import (
	"errors"
	"path/filepath"
	"sync"
)

const MaxPrefix = 4096
const MaxPathDepth = 64

var ErrDenied = errors.New("guarded file access denied")

const lookupUnverifiedMessage = "Linux requires verified case-sensitive lookup in every containing directory."

var errLookupUnverified = errors.New("case-sensitive directory lookup could not be verified")

var (
	errAliasUnverified = errors.New("native Windows name or alias metadata could not be verified")
	errAliasChanged    = errors.New("native Windows name or alias metadata changed")
)

func aliasMessage(status Status) string {
	if status == AliasChanged {
		return "Windows path or alias metadata changed. A fresh access decision is required."
	}
	return "Windows name, case or volume metadata could not rule out a sensitive resource."
}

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

// approval pins one file identity and its parent for review. The session
// grants content permission separately. Close releases both native pins.
type approval struct {
	mu       sync.Mutex
	path     string
	parent   identity
	file     identity
	pin      nativeFile
	scope    *parent
	evidence candidateEvidence
}

func closeCandidatePin(pin nativeFile) error {
	if pin == 0 {
		return nil
	}
	return pin.close()
}

// pinFile records the identity using metadata access. It reads no file data.
func pinFile(path string) (*approval, error) {
	return pinCandidate(path, nil)
}

func pinCandidate(path string, excluded *sensitivePaths) (*approval, error) {
	if !ValidPath(path) || !allowedName(path) {
		return nil, ErrDenied
	}
	if excluded != nil && excluded.full {
		return nil, &AccessError{Status: BudgetExhausted}
	}
	if excluded.blocksReference(path) {
		return nil, &AccessError{Status: ResourceExcluded}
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
	var evidence candidateEvidence
	if err = excluded.checkObject(id); err == nil {
		evidence, err = scope.resourceEvidence(pin, path)
		if err == nil {
			_, err = evidence.screen(excluded, &pin)
		}
	}
	if err != nil {
		return nil, errors.Join(ErrDenied, err, closeCandidatePin(pin), scope.close())
	}
	if err := scope.keepIdentityPin(); err != nil {
		return nil, errors.Join(err, pin.close(), scope.close())
	}
	return &approval{path: path, parent: scope.id, file: id, pin: pin, scope: scope, evidence: evidence}, nil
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
	if err := scope.verifyScope(a.scope); err != nil {
		return nil, errors.Join(err, scope.close())
	}
	return scope, nil
}

func (a *approval) verifyCandidate(path string, excluded *sensitivePaths) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	scope, err := a.verifiedParent(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, scope.close()) }()
	file, id, err := scope.openFile(filepath.Base(path), false, identity{})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeCandidatePin(file)) }()
	if id != a.file {
		return ErrDenied
	}
	if err := excluded.checkObject(id); err != nil {
		return err
	}
	evidence, err := a.verifyEvidence(scope, file, path)
	if err == nil && excluded != nil {
		_, err = evidence.screen(excluded, &file)
	}
	return err
}

func (a *approval) verifyEvidence(scope *parent, file nativeFile, path string) (candidateEvidence, error) {
	evidence, err := scope.resourceEvidence(file, path)
	if err != nil {
		return evidence, err
	}
	return evidence, evidence.verify(a.evidence)
}

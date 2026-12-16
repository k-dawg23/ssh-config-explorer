package guarded

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func newFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	writeFixture(t, path, "Host synthetic.example\n")
	return path
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func approvedFixture(t *testing.T, path string) *approval {
	t.Helper()
	approved, err := pinFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = approved.Close() })
	return approved
}

func rejectApproval(t *testing.T, path string) {
	t.Helper()
	if approval, err := pinFile(path); err == nil {
		_ = approval.Close()
		t.Fatal("unexpected approval")
	}
}

func rejectRead(t *testing.T, approval *approval, path string) {
	t.Helper()
	if data, err := approval.readPrefix(path, MaxPrefix); err == nil || len(data) != 0 {
		t.Fatal("returned data or accepted a disallowed read")
	}
}

func TestApprovedAccess(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	got, err := a.readPrefix(path, 4)
	if err != nil || string(got) != "Host" {
		t.Fatalf("prefix %q, error %v", got, err)
	}
	unapproved := filepath.Join(filepath.Dir(path), "other")
	writeFixture(t, unapproved, "Host unapproved.example\n")
	rejectRead(t, a, unapproved)
	denied := filepath.Join(filepath.Dir(path), "id_synthetic")
	writeFixture(t, denied, "synthetic sentinel")
	rejectApproval(t, denied)
	if _, err := a.readPrefix(path, MaxPrefix+1); err == nil {
		t.Fatal("accepted an oversized prefix")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	rejectRead(t, a, path)
}

func TestHardLink(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	alias := filepath.Join(filepath.Dir(path), "alias")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	rejectApproval(t, alias)
	rejectRead(t, a, path)
}

func TestReplacedFile(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, "Host replacement.example\n")
	rejectRead(t, a, path)
}

func TestConcurrentSubstitution(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	original := path + ".original"
	replacement := path + ".replacement"
	writeFixture(t, replacement, "Host replacement.example\n")
	firstMove := make(chan struct{})
	resume := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		if err := swapFiles(path, original, replacement, true); err != nil {
			result <- err
			close(firstMove)
			return
		}
		close(firstMove)
		<-resume
		for i := 0; i < 180; i++ {
			if err := swapFiles(path, original, replacement, i%2 != 0); err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}()
	<-firstMove
	data, firstErr := a.readPrefix(path, MaxPrefix)
	close(resume)
	unexpected := firstErr == nil || len(data) != 0
	for i := 0; i < 400; i++ {
		data, err := a.readPrefix(path, MaxPrefix)
		if err == nil && !bytes.Equal(data, []byte("Host synthetic.example\n")) {
			unexpected = true
		}
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if unexpected {
		t.Fatal("substitution yielded unapproved bytes")
	}
}

func swapFiles(path, original, replacement string, toReplacement bool) error {
	away, into := original, replacement
	if !toReplacement {
		away, into = replacement, original
	}
	if err := os.Rename(path, away); err != nil {
		return err
	}
	return os.Rename(into, path)
}

func TestSymlinks(t *testing.T) {
	path := newFixture(t)
	external := newFixture(t)
	for name, target := range map[string]string{"inside": path, "outside": external, "directory": filepath.Dir(external)} {
		t.Run(name, func(t *testing.T) {
			alias := filepath.Join(filepath.Dir(path), name)
			if err := os.Symlink(target, alias); err != nil {
				if symlinkUnavailable(err) {
					t.Skip("native symlink privilege unavailable")
				}
				t.Fatal(err)
			}
			rejectApproval(t, alias)
			if name == "directory" {
				rejectApproval(t, filepath.Join(alias, "config"))
			}
		})
	}
}

// readPrefix reads at most limit bytes after revalidating the approved path,
// parent and file on native handles. Foundation tests use it to isolate native guard behaviour.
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

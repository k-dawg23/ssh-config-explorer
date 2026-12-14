package guarded

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func symlinkUnavailable(error) bool { return false }

func TestForbiddenLinuxObjects(t *testing.T) {
	path := newFixture(t)
	dir := filepath.Dir(path)
	if ValidPath(dir + "/../config") {
		t.Fatal("accepted parent traversal")
	}
	rejectApproval(t, dir+"/../config")

	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	rejectApproval(t, fifo)
	socket := filepath.Join(dir, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	rejectApproval(t, socket)
	rejectApproval(t, dir)
}

func TestLinuxMountBoundary(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "ssh-explorer-synthetic-")
	if err != nil {
		t.Skipf("no writable tmpfs fixture mount: %v", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config")
	writeFixture(t, path, "Host mount.example\n")
	if a, err := Approve(path); !errors.Is(err, unix.EXDEV) {
		if a != nil {
			_ = a.Close()
		}
		t.Fatalf("expected mount crossing rejection, got %v", err)
	}
}

func TestLinuxReopenPinnedObject(t *testing.T) {
	path := newFixture(t)
	p, err := openParent(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	pin, id, err := p.openFile("config", false, identity{})
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, "Host replacement.example\n")
	reader, err := openLinuxReader(pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	got, err := reader.snapshot()
	if err != nil || got.id != id {
		t.Fatalf("unexpected descriptor identity: %v", err)
	}
	b := make([]byte, 22)
	n, err := reader.Read(b)
	if err != nil || string(b[:n]) != "Host synthetic.example" {
		t.Fatalf("unexpected descriptor bytes %q: %v", b[:n], err)
	}
}

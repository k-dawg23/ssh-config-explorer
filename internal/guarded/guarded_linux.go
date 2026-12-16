package guarded

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/user"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Add one so the zero value is closed, including when open returns descriptor 0.
type nativeFile int

func (f nativeFile) fd() int      { return int(f) - 1 }
func (f nativeFile) close() error { return unix.Close(f.fd()) }
func (f nativeFile) Read(b []byte) (int, error) {
	for {
		n, err := unix.Read(f.fd(), b)
		if !errors.Is(err, unix.EINTR) {
			if err == nil && n == 0 {
				return 0, io.EOF
			}
			return n, err
		}
	}
}

// The Linux guard permits neither path aliases through links nor hard links.
type candidateEvidence string

type resourceMappings struct{}

func (resourceMappings) verify() error { return nil }

func (*approval) revalidateAdmission(*parent, string, resourceMappings) error { return nil }

func (p *parent) resourceEvidence(_ nativeFile, path string) (candidateEvidence, error) {
	return candidateEvidence(path), nil
}

func (candidateEvidence) verify(candidateEvidence) error { return nil }

func (candidateEvidence) corroborate(windowsNames) error { return nil }

func (p *parent) verifyScope(*parent) error { return nil }

func (e candidateEvidence) screen(excluded *sensitivePaths, _ *nativeFile) (resourceMappings, error) {
	if excluded.blocks(string(e)) {
		return resourceMappings{}, &AccessError{Status: ResourceExcluded}
	}
	return resourceMappings{}, nil
}

type identity struct {
	device uint64
	inode  uint64
}

type snapshot struct {
	id    identity
	size  int64
	mtime unix.Timespec
	ctime unix.Timespec
}

func (f nativeFile) snapshot() (snapshot, error) {
	var s unix.Stat_t
	if err := unix.Fstat(f.fd(), &s); err != nil {
		return snapshot{}, err
	}
	if s.Mode&unix.S_IFMT != unix.S_IFREG || s.Nlink != 1 {
		return snapshot{}, ErrDenied
	}
	return snapshot{identity{s.Dev, s.Ino}, s.Size, s.Mtim, s.Ctim}, nil
}

func validNativePath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsRune(path, 0) &&
		validParts(strings.Split(path[1:], "/"))
}

func samePath(a, b string) bool { return a == b }

func accountHome() (string, error) {
	account, err := user.LookupId(strconv.Itoa(unix.Getuid()))
	if err != nil {
		return "", err
	}
	return account.HomeDir, nil
}

const noRedirect = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS |
	unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

type checkedDirectory struct {
	handle nativeFile
	name   string
	id     identity
	stamp  [2]unix.Timespec
}

type parent struct {
	handle nativeFile
	id     identity
	route  []checkedDirectory
	fsType int64
}

// Keep the parent identity pinned for consent. Operations build a fresh route
// instead of retaining one descriptor per ancestor for every pending review.
func (p *parent) keepIdentityPin() error {
	var err error
	for _, dir := range p.route[:len(p.route)-1] {
		err = errors.Join(err, dir.handle.close())
	}
	p.route = nil
	return err
}

func (p *parent) close() error {
	var err error
	if len(p.route) != 0 {
		err = p.keepIdentityPin()
	}
	return errors.Join(err, p.handle.close())
}

// Linux listings carry no directory observation identity.
func (p *parent) verifyObservedDirectory(observed directoryObservation) error {
	if p.id != observed.id {
		return ErrDenied
	}
	return nil
}

func openParent(path string) (_ *parent, err error) {
	if len(path) >= unix.PathMax || (path != "/" && !validNativePath(path)) {
		return nil, ErrDenied
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	p := &parent{handle: nativeFile(root + 1)}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.close())
		}
	}()

	var fs unix.Statfs_t
	if err := unix.Fstatfs(root, &fs); err != nil {
		return nil, errors.Join(errLookupUnverified, err)
	}
	p.fsType = int64(fs.Type)
	if err := verifyLinuxFilesystem(root, p.fsType); err != nil {
		return nil, errors.Join(errLookupUnverified, err)
	}

	if err := p.checkDirectory(""); err != nil {
		return nil, err
	}
	if path != "/" {
		for _, name := range strings.Split(path[1:], "/") {
			fd, err := unix.Openat2(p.handle.fd(), name, &unix.OpenHow{
				Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
			})
			if err != nil {
				return nil, fmt.Errorf("open guarded directory: %w", err)
			}
			p.handle = nativeFile(fd + 1)
			if err := p.checkDirectory(name); err != nil {
				return nil, err
			}
		}
	}
	if err := p.verifyRoute(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *parent) checkDirectory(name string) error {
	var stat unix.Stat_t
	err := unix.Fstat(p.handle.fd(), &stat)
	// Include the new handle before checking it so all error paths close it.
	p.id = identity{stat.Dev, stat.Ino}
	p.route = append(p.route, checkedDirectory{
		handle: p.handle, name: name, id: p.id, stamp: [2]unix.Timespec{stat.Mtim, stat.Ctim},
	})
	if err != nil {
		return errors.Join(errLookupUnverified, err)
	}
	return p.checkLookupMode(p.handle)
}

func (p *parent) checkLookupMode(dir nativeFile) error {
	if p.fsType == unix.EXT4_SUPER_MAGIC || p.fsType == unix.TMPFS_MAGIC {
		if err := verifyLinuxDirectoryFlags(dir.fd()); err != nil {
			return errors.Join(errLookupUnverified, err)
		}
	}
	return nil
}

// Stamps bracket the guarded lookups on the pinned route. A directory rename,
// entry change or attribute change observed during the operation invalidates
// the evidence. Recheck from the leaf back to the root.
func (p *parent) verifyRoute() error {
	if len(p.route) == 0 {
		return ErrDenied
	}
	for i := len(p.route) - 1; i >= 0; i-- {
		dir := p.route[i]
		stamp, err := directoryStamp(dir.handle.fd())
		if err != nil || stamp != dir.stamp {
			return errors.Join(errLookupUnverified, err)
		}
	}
	return nil
}

// Reconfirm each checked edge from root before enumeration or a data-capable
// open. Stamps can detect concurrent mutation, and the second lookup checks
// actual identity and mode even when a timestamp has coarse granularity.
func (p *parent) revalidateLookup() error {
	for i, dir := range p.route {
		if err := p.checkLookupMode(dir.handle); err != nil {
			return err
		}
		if i == 0 {
			continue
		}
		fd, err := unix.Openat2(p.route[i-1].handle.fd(), dir.name, &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
		})
		if err != nil {
			return errors.Join(errLookupUnverified, err)
		}
		var stat unix.Stat_t
		err = errors.Join(unix.Fstat(fd, &stat), unix.Close(fd))
		if err != nil || (identity{stat.Dev, stat.Ino}) != dir.id {
			return errors.Join(errLookupUnverified, err)
		}
	}
	return p.verifyRoute()
}

func (p *parent) openFile(name string, read bool, expected identity) (nativeFile, identity, error) {
	if err := p.verifyRoute(); err != nil {
		return 0, identity{}, err
	}
	fd, err := unix.Openat2(p.handle.fd(), name, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return 0, identity{}, fmt.Errorf("open metadata handle: %w", err)
	}
	file := nativeFile(fd + 1)
	info, err := file.snapshot()
	if err != nil || info.id.device != p.id.device || (read && info.id != expected) {
		_ = file.close()
		return 0, identity{}, ErrDenied
	}
	if err := p.verifyRoute(); err != nil {
		return 0, identity{}, errors.Join(err, file.close())
	}
	if !read {
		return file, info.id, nil
	}
	defer file.close()
	if err := p.revalidateLookup(); err != nil {
		return 0, identity{}, err
	}
	reader, err := openLinuxReader(file)
	if err != nil {
		return 0, identity{}, err
	}
	verified, err := reader.snapshot()
	if err != nil || verified != info {
		_ = reader.close()
		return 0, identity{}, ErrDenied
	}
	if err := p.verifyRoute(); err != nil {
		return 0, identity{}, errors.Join(err, reader.close())
	}
	return reader, info.id, nil
}

// Resolve the kernel's descriptor link over verified procfs while the descriptor
// remains live. The selected filesystem path is never reopened for data access.
func openLinuxReader(file nativeFile) (nativeFile, error) {
	proc, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(proc, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return 0, ErrDenied
	}
	fds, err := unix.Openat2(proc, strconv.Itoa(unix.Getpid())+"/fd", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return 0, err
	}
	defer unix.Close(fds)
	fd, err := unix.Openat(fds, strconv.Itoa(file.fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	return nativeFile(fd + 1), nil
}

// listNames enumerates native directory records through the verified handle.
// Only a fixed-size kernel batch and one parsed name at a time cross this boundary.
func (p *parent) listNames(inspect func(directoryName) bool, _ bool) (err error) {
	if err := p.revalidateLookup(); err != nil {
		return err
	}
	fd, err := openLinuxDirectoryMetadata(p.handle.fd())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	if err := inspectLinuxNames(fd, inspect); err != nil {
		return err
	}
	return p.verifyRoute()
}

func inspectLinuxNames(fd int, inspect func(directoryName) bool) error {
	const lengthOffset = int(unsafe.Offsetof(unix.Dirent{}.Reclen))
	const typeOffset = int(unsafe.Offsetof(unix.Dirent{}.Type))
	const nameOffset = int(unsafe.Offsetof(unix.Dirent{}.Name))
	var buf [8192]byte
	for {
		n, err := unix.ReadDirent(fd, buf[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		for records := buf[:n]; len(records) != 0; {
			if len(records) <= nameOffset {
				return ErrDenied
			}
			length := int(binary.NativeEndian.Uint16(records[lengthOffset:]))
			if length <= nameOffset || length > len(records) {
				return ErrDenied
			}
			_, _, names := unix.ParseDirent(records[:length], 1, nil)
			if len(names) != 0 {
				kind := otherEntry
				switch records[typeOffset] {
				case unix.DT_DIR:
					kind = directoryEntry
				case unix.DT_LNK, unix.DT_UNKNOWN:
					kind = unresolvedEntry
				}
				if !inspect(directoryName{name: names[0], kind: kind}) {
					return nil
				}
			}
			records = records[length:]
		}
	}
}

func directoryStamp(fd int) ([2]unix.Timespec, error) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return [2]unix.Timespec{stat.Mtim, stat.Ctim}, err
}

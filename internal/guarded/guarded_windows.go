package guarded

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

type nativeFile windows.Handle

func (f nativeFile) close() error { return windows.CloseHandle(windows.Handle(f)) }

func (f nativeFile) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(windows.Handle(f), b, &n, nil)
	if errors.Is(err, windows.ERROR_HANDLE_EOF) || (err == nil && n == 0) {
		err = io.EOF
	}
	return int(n), err
}

// Use the filesystem's normalised name to screen a candidate selected
// through an alternate spelling such as an NTFS short name.
func (f nativeFile) resourcePath(path string) (string, error) {
	name := make([]uint16, len(path)+1)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f), &name[0], uint32(len(name)), 0)
	if err == nil && int(n) >= len(name) && n <= MaxPathDepth*256+4 {
		name = make([]uint16, n)
		n, err = windows.GetFinalPathNameByHandle(windows.Handle(f), &name[0], uint32(len(name)), 0)
	}
	if err != nil || int(n) >= len(name) {
		return "", ErrDenied
	}
	actual, ok := strings.CutPrefix(windows.UTF16ToString(name[:n]), `\\?\`)
	if !ok || !ValidPath(actual) {
		return "", ErrDenied
	}
	return filepath.Clean(actual), nil
}

type identity struct {
	volume uint64
	fileID [16]byte
}

type snapshot struct {
	id     identity
	size   uint64
	write  int64
	change int64
}

type basicFileInfo struct {
	creation int64
	access   int64
	write    int64
	change   int64
	flags    uint32
	padding  uint32
}

func (f nativeFile) basicInfo() (basicFileInfo, error) {
	var info basicFileInfo
	err := windows.GetFileInformationByHandleEx(windows.Handle(f), windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return info, err
}

func (f nativeFile) inspect(dir bool) (identity, windows.ByHandleFileInformation, error) {
	h := windows.Handle(f)
	var info windows.ByHandleFileInformation
	kind, err := windows.GetFileType(h)
	if err != nil {
		return identity{}, info, errors.Join(ErrDenied, err)
	}
	if kind != windows.FILE_TYPE_DISK {
		return identity{}, info, ErrDenied
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return identity{}, info, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir ||
		(!dir && info.NumberOfLinks != 1) {
		return identity{}, info, ErrDenied
	}
	var id identity
	err = windows.GetFileInformationByHandleEx(h, windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)))
	if err != nil {
		return identity{}, info, errors.Join(ErrDenied, err)
	}
	if id.fileID == [16]byte{} {
		return identity{}, info, ErrDenied
	}
	return id, info, nil
}

func (f nativeFile) snapshot() (snapshot, error) {
	id, info, err := f.inspect(false)
	if err != nil {
		return snapshot{}, err
	}
	basic, err := f.basicInfo()
	if err != nil {
		return snapshot{}, err
	}
	return snapshot{id, uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow), basic.write, basic.change}, nil
}

func validNativePath(path string) bool {
	if len(path) < 4 || len(path) > 64*255*4+67 || !utf8.ValidString(path) ||
		!strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(path[0])) ||
		path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return false
	}
	parts := strings.Split(strings.ReplaceAll(path[3:], "/", `\`), `\`)
	if !validParts(parts) {
		return false
	}
	for _, part := range parts {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
			strings.ContainsAny(part, "<>:\"|?*") {
			return false
		}
		units := 0
		for _, r := range part {
			units += utf16.RuneLen(r)
			if r < 32 || units > 255 {
				return false
			}
		}
		stem, _, _ := strings.Cut(part, ".")
		stem = strings.ToUpper(strings.TrimRight(stem, " "))
		switch stem {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
			return false
		}
		if port := strings.TrimPrefix(strings.TrimPrefix(stem, "COM"), "LPT"); port != stem &&
			len([]rune(port)) == 1 && strings.Contains("0123456789¹²³", port) {
			return false
		}
	}
	return true
}

func samePath(a, b string) bool { return strings.EqualFold(a, b) }

func accountHome() (string, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer token.Close()
	return token.GetUserProfileDirectory()
}

var localDiskDevice = regexp.MustCompile(`(?i)^\\Device\\HarddiskVolume[0-9]+$`)

type parent struct {
	chain    []nativeFile
	id       identity
	openName string // Final component, or the verified NT device root for a root-only chain.
}

func (p *parent) close() error {
	var err error
	for i := len(p.chain) - 1; i >= 0; i-- {
		err = errors.Join(err, p.chain[i].close())
	}
	return err
}

// Windows retains the guarded handle chain to pin the reviewed route.
func (p *parent) keepIdentityPin() error { return nil }

func (p *parent) hasDirectory(observed directoryObservation) bool {
	// openParent retains the native volume root and one handle per component.
	depth := strings.Count(observed.path[len(filepath.VolumeName(observed.path)):], `\`)
	if depth >= len(p.chain) {
		return false
	}
	id, _, err := p.chain[depth].inspect(true)
	return err == nil && id == observed.id
}

func openParent(path string) (*parent, error) {
	drive := filepath.VolumeName(path)
	if windows.GetDriveType(windows.StringToUTF16Ptr(drive+`\`)) != windows.DRIVE_FIXED {
		return nil, ErrDenied
	}
	target := make([]uint16, 4096)
	if _, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(drive), &target[0], uint32(len(target))); err != nil {
		return nil, err
	}
	device := windows.UTF16ToString(target)
	if !localDiskDevice.MatchString(device) {
		return nil, ErrDenied
	}
	rootName := device + `\`
	root, err := ntOpen(0, rootName, true, windows.FILE_TRAVERSE)
	if err != nil {
		return nil, err
	}
	p := &parent{chain: []nativeFile{root}, openName: rootName}
	keep := false
	defer func() {
		if !keep {
			p.close()
		}
	}()

	var fs [32]uint16
	if err := windows.GetVolumeInformationByHandle(windows.Handle(root),
		nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" {
		return nil, ErrDenied
	}
	rootID, _, err := root.inspect(true)
	if err != nil {
		return nil, err
	}
	p.id = rootID
	partPath := strings.TrimPrefix(path[len(drive):], `\`)
	if partPath != "" {
		for _, part := range strings.Split(partPath, `\`) {
			dir, err := ntOpen(p.chain[len(p.chain)-1], part, true, windows.FILE_TRAVERSE)
			if err != nil {
				return nil, err
			}
			p.chain = append(p.chain, dir)
			id, _, err := dir.inspect(true)
			if err != nil || id.volume != rootID.volume {
				return nil, ErrDenied
			}
			p.id = id
			p.openName = part
		}
	}
	keep = true
	return p, nil
}

func (p *parent) openFile(name string, read bool, expected identity) (nativeFile, identity, error) {
	var access uint32
	if read {
		access = windows.FILE_READ_DATA
	}
	file, err := ntOpen(p.chain[len(p.chain)-1], name, false, access)
	if err != nil {
		return 0, identity{}, err
	}
	id, _, err := file.inspect(false)
	if err != nil || id.volume != p.id.volume || (read && id != expected) {
		_ = file.close()
		return 0, identity{}, ErrDenied
	}
	return file, id, nil
}

func ntOpen(root nativeFile, name string, dir bool, access uint32) (nativeFile, error) {
	// The pinned x/sys constructor computes a 16-bit byte length. Bound the
	// UTF-8 input before conversion so adding a UTF-16 NUL cannot overflow.
	if len(name) > 4096 {
		return 0, ErrDenied
	}
	filename, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: windows.Handle(root),
		ObjectName:    filename,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	access |= windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if dir {
		// Retained directory handles deny rename/deletion during traversal and use.
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		share |= windows.FILE_SHARE_DELETE
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, 0, share,
		windows.FILE_OPEN, options, 0, 0)
	if err != nil {
		var native windows.NTStatus
		if errors.As(err, &native) {
			err = errors.Join(err, native.Errno())
		}
		return 0, fmt.Errorf("open guarded handle: %w", err)
	}
	return nativeFile(handle), nil
}

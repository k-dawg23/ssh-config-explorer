package guarded

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ntQueryDirectoryFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryDirectoryFile")

const (
	fileIdExtdDirectoryInformation     = 60
	fileIdExtdBothDirectoryInformation = 63
)

// listNames acquires LIST_DIRECTORY separately, relative to the retained
// immediate parent (or using the checked native device for a volume root).
// ReOpenFile documents a CreateFile handle as input. The guard uses NtCreateFile
// and can use the same no-reparse, ACL-checked open for the listing handle.
func (p *parent) listNames(inspect func(directoryName) bool, corroborate bool) (err error) {
	if err := ntQueryDirectoryFile.Find(); err != nil {
		return fmt.Errorf("resolve NtQueryDirectoryFile: %w", err)
	}
	var root nativeFile
	if len(p.chain) > 1 {
		root = p.chain[len(p.chain)-2]
	}
	handle, err := ntOpen(root, p.openName, true, windows.FILE_LIST_DIRECTORY)
	if err != nil {
		var status windows.NTStatus
		if errors.As(err, &status) {
			return fmt.Errorf("reopen directory for listing: NtCreateFile NTSTATUS 0x%08x: %w", uint32(status), err)
		}
		return fmt.Errorf("reopen directory for listing: %w", err)
	}
	defer func() {
		if closeErr := handle.close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close directory listing handle: %w", closeErr))
		}
	}()
	before, err := p.directoryStamp(handle)
	if err != nil {
		return fmt.Errorf("verify listing handle before enumeration: %w", err)
	}
	class := fileIdExtdDirectoryInformation
	if corroborate {
		class = fileIdExtdBothDirectoryInformation
	}
	if err := queryWindowsNames(handle, p.id.volume, class, inspect); err != nil {
		return err
	}
	after, err := p.directoryStamp(handle)
	if err != nil {
		return fmt.Errorf("verify listing handle after enumeration: %w", err)
	}
	if before != after {
		return fmt.Errorf("directory metadata changed during enumeration: %w", ErrDenied)
	}
	return nil
}

func (p *parent) directoryStamp(handle nativeFile) ([2]int64, error) {
	id, _, err := handle.inspect(true)
	if err != nil {
		return [2]int64{}, fmt.Errorf("inspect directory type and identity: %w", err)
	}
	if id != p.id {
		return [2]int64{}, fmt.Errorf("directory identity mismatch: %w", ErrDenied)
	}
	info, err := handle.basicInfo()
	if err != nil {
		return [2]int64{}, fmt.Errorf("query directory change metadata: %w", err)
	}
	if info.flags&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.flags&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return [2]int64{}, fmt.Errorf("unexpected directory attributes: %w", ErrDenied)
	}
	return [2]int64{info.write, info.change}, nil
}

func queryWindowsNames(handle nativeFile, volume uint64, class int, inspect func(directoryName) bool) error {
	// The record ABI requires 8-byte alignment. Read at most 8 KiB per call.
	var buffer [1024]uint64
	bytes := unsafe.Slice((*byte)(unsafe.Pointer(&buffer[0])), int(unsafe.Sizeof(buffer)))
	for {
		var ioStatus windows.IO_STATUS_BLOCK
		// ntOpen creates a private, synchronous nonalert handle with SYNCHRONIZE.
		// The I/O manager completes the request before returning. Use the
		// syscall's NTSTATUS and use Information only on STATUS_SUCCESS.
		// A fresh handle starts the scan. Later calls resume it without a filter.
		result, _, _ := ntQueryDirectoryFile.Call(uintptr(handle), 0, 0, 0,
			uintptr(unsafe.Pointer(&ioStatus)), uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(bytes)), uintptr(class), 0, 0, 0)
		switch status := windows.NTStatus(result); status {
		case windows.STATUS_NO_MORE_FILES:
			return nil
		case windows.STATUS_SUCCESS:
			if ioStatus.Information == 0 || ioStatus.Information > uintptr(len(bytes)) {
				return fmt.Errorf("NtQueryDirectoryFile: STATUS_SUCCESS with invalid Information size %d: %w",
					ioStatus.Information, ErrDenied)
			}
		default:
			if class == fileIdExtdBothDirectoryInformation && (status == windows.STATUS_INVALID_INFO_CLASS || status == windows.STATUS_NOT_SUPPORTED) {
				return errAliasUnverified
			}
			return fmt.Errorf("NtQueryDirectoryFile: NTSTATUS 0x%08x: %w", uint32(status), status)
		}
		more, err := inspectWindowsNames(bytes[:ioStatus.Information], volume, class, inspect)
		if err != nil {
			return fmt.Errorf("process NtQueryDirectoryFile records: %w", err)
		}
		if !more {
			return nil
		}
	}
}

// Both layouts carry primary names and 128-bit IDs. Class 63 adds a DOS name
// slot before the primary name. Only primary names participate in expansion.
func inspectWindowsNames(records []byte, volume uint64, class int, inspect func(directoryName) bool) (bool, error) {
	const attributesOffset, nameLengthOffset, idOffset, idEnd = 56, 60, 72, 88
	const shortLengthOffset, shortNameOffset, shortNameEnd = 88, 90, 114
	nameOffset := idEnd
	if class == fileIdExtdBothDirectoryInformation {
		nameOffset = shortNameEnd
	}
	for {
		if len(records) < nameOffset {
			return false, fmt.Errorf("truncated directory record header: %w", ErrDenied)
		}
		next := int(binary.LittleEndian.Uint32(records))
		record := records
		if next != 0 {
			if next < nameOffset || next%8 != 0 || next > len(records)-nameOffset {
				return false, fmt.Errorf("invalid directory record offset: %w", ErrDenied)
			}
			record = records[:next]
		}
		length := int(binary.LittleEndian.Uint32(record[nameLengthOffset:]))
		if length <= 0 || length%2 != 0 || length > len(record)-nameOffset {
			return false, fmt.Errorf("invalid directory record name length: %w", ErrDenied)
		}
		name := decodeWindowsEntryName(record[nameOffset : nameOffset+length])
		if name != "." && name != ".." {
			entry := directoryName{name: name, id: identity{volume: volume}}
			copy(entry.id.fileID[:], record[idOffset:idEnd])
			if entry.id.fileID == [16]byte{} {
				entry.name = ""
			}
			if class == fileIdExtdBothDirectoryInformation && entry.name != "" {
				entry.names = windowsNames{primary: entry.name}
				shortLength := int(record[shortLengthOffset])
				switch {
				case shortLength == 0:
					entry.names.state = alternateAbsent
				case shortLength%2 == 0 && shortLength <= shortNameEnd-shortNameOffset:
					short := decodeWindowsEntryName(record[shortNameOffset : shortNameOffset+shortLength])
					if couldBeDOSName(short) {
						entry.names.alternate, entry.names.state = short, alternatePresent
					}
				}
			}
			attributes := binary.LittleEndian.Uint32(record[attributesOffset:])
			switch {
			case attributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0:
				entry.kind = unresolvedEntry
			case attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
				entry.kind = directoryEntry
			}
			if !inspect(entry) {
				return false, nil
			}
		}
		if next == 0 {
			return true, nil
		}
		records = records[next:]
	}
}

func decodeWindowsEntryName(encoded []byte) string {
	var name [255]uint16
	units := len(encoded) / 2
	if units > len(name) {
		return ""
	}
	for i := range units {
		name[i] = binary.LittleEndian.Uint16(encoded[i*2:])
	}
	// Reject unpaired surrogates instead of resolving the lossy replacement
	// spelling to a possibly different file. U+FFFD itself is a valid name.
	for i := 0; i < units; i++ {
		unit := name[i]
		if unit >= 0xd800 && unit <= 0xdbff && i+1 < units &&
			name[i+1] >= 0xdc00 && name[i+1] <= 0xdfff {
			i++
		} else if unit == 0 || (unit >= 0xd800 && unit <= 0xdfff) {
			return ""
		}
	}
	decoded := string(utf16.Decode(name[:units]))
	if strings.ContainsAny(decoded, `/\`) {
		return ""
	}
	return decoded
}

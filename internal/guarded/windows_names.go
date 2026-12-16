package guarded

import (
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type alternateState uint8

const (
	alternateUnknown alternateState = iota
	alternateAbsent
	alternatePresent
)

type windowsCaseMode uint8

const (
	windowsCaseUnknown windowsCaseMode = iota
	windowsCaseInsensitive
	windowsCaseSensitive
)

type windowsNames struct {
	primary   string
	alternate string
	state     alternateState
}

func (n windowsNames) corroborate(listed windowsNames) error {
	if listed.primary == "" {
		return nil // this lookup did not originate from an alias-aware listing
	}
	if n.state == alternateUnknown || listed.state == alternateUnknown {
		return errAliasUnverified
	}
	if n != listed {
		return errAliasChanged
	}
	return nil
}

type windowsComponent struct {
	names windowsNames
	mode  windowsCaseMode // lookup mode of the containing directory
}

type windowsIdentity struct {
	volume uint64
	fileID [16]byte
}

type windowsDirectoryEvidence struct {
	id    windowsIdentity
	names windowsNames
	mode  windowsCaseMode // lookup mode in this directory
}

type windowsRoute struct {
	device      string
	primaryPath string
	dirs        []windowsDirectoryEvidence // volume root followed by retained parents
}

func (r windowsRoute) same(other windowsRoute) bool {
	return r.device == other.device && r.primaryPath == other.primaryPath && slices.Equal(r.dirs, other.dirs)
}

type windowsCandidateEvidence struct {
	route windowsRoute
	id    windowsIdentity
	names windowsNames
}

func (e windowsCandidateEvidence) corroborate(listed windowsNames) error {
	return e.names.corroborate(listed)
}

func (e windowsCandidateEvidence) verify(approved windowsCandidateEvidence) error {
	if e.id != approved.id || e.names != approved.names || !e.route.same(approved.route) {
		return errAliasChanged
	}
	return nil
}

func (e windowsCandidateEvidence) screenNames() error {
	if !allowedName(e.names.primary) ||
		(e.names.state == alternatePresent && !allowedName(e.names.alternate)) {
		return &AccessError{Status: ResourceExcluded}
	}
	// A failed leaf query could conceal a recognised sensitive DOS name.
	if e.names.primary == "" || e.names.state == alternateUnknown {
		return errAliasUnverified
	}
	return nil
}

type nameMatch uint8

const (
	nameDifferent nameMatch = iota
	namePossible
	nameEquivalent
)

// decodeAlternateName reads FILE_NAME_INFORMATION on a successful query.
// Only the documented no-name status establishes absence.
func decodeAlternateName(record []byte, absent bool) (string, alternateState) {
	if absent {
		return "", alternateAbsent
	}
	if len(record) < 4 {
		return "", alternateUnknown
	}
	size := binary.LittleEndian.Uint32(record)
	if size == 0 || size%2 != 0 || size > 24 || size != uint32(len(record)-4) {
		return "", alternateUnknown
	}
	var units [12]uint16
	for i := range int(size / 2) {
		units[i] = binary.LittleEndian.Uint16(record[4+2*i:])
	}
	name, ok := strictUTF16(units[:size/2])
	if !ok || !couldBeDOSName(name) {
		return "", alternateUnknown
	}
	return name, alternatePresent
}

func strictUTF16(units []uint16) (string, bool) {
	for i := 0; i < len(units); i++ {
		unit := units[i]
		if unit >= 0xd800 && unit <= 0xdbff && i+1 < len(units) &&
			units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			i++
		} else if unit == 0 || (unit >= 0xd800 && unit <= 0xdfff) {
			return "", false
		}
	}
	return string(utf16.Decode(units)), true
}

// This overapproximates an 8.3 name without guessing the volume's OEM
// encoding. An unknown alternate slot can only conceal a DOS-shaped name.
func couldBeDOSName(name string) bool {
	base, ext, hasDot := strings.Cut(name, ".")
	return base != "" && len([]rune(base)) <= 8 && len([]rune(ext)) <= 3 &&
		(!hasDot || ext != "") && !strings.ContainsRune(ext, '.') &&
		!strings.ContainsAny(name, ` "<>:/\|?*`) &&
		!strings.ContainsFunc(name, func(r rune) bool { return r < 32 })
}

func compareWindowsName(a, b string, mode windowsCaseMode) nameMatch {
	if a == b {
		return nameEquivalent
	}
	// NTFS uses the volume's upcase table for insensitive lookup. ASCII
	// pairs have known folding. A differing non-ASCII unit can be unresolved.
	uncertain := mode != windowsCaseInsensitive
	for len(a) > 0 && len(b) > 0 {
		ar, an := utf8.DecodeRuneInString(a)
		br, bn := utf8.DecodeRuneInString(b)
		a, b = a[an:], b[bn:]
		if ar == br {
			continue
		}
		if utf16.RuneLen(ar) != utf16.RuneLen(br) {
			return nameDifferent
		}
		if ar > 127 || br > 127 {
			uncertain = true
		} else if upperASCII(ar) != upperASCII(br) {
			return nameDifferent
		}
	}
	if a != "" || b != "" {
		return nameDifferent
	}
	if uncertain {
		// Retain a potential case-only match until the lookup semantics
		// of the flagged directory (and both of its name slots) are proven.
		return namePossible
	}
	return nameEquivalent
}

func upperASCII(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r - ('a' - 'A')
	}
	return r
}

func (c windowsComponent) compare(name string) nameMatch {
	match := compareWindowsName(name, c.names.primary, c.mode)
	switch c.names.state {
	case alternatePresent:
		match = max(match, compareWindowsName(name, c.names.alternate, c.mode))
	case alternateUnknown:
		if match == nameDifferent && couldBeDOSName(name) {
			match = namePossible
		}
	}
	return match
}

// Compare the path from the leaf back to the volume root. With an unresolved
// DOS device mapping, the reference can start below the candidate's root.
func compareWindowsRoute(components []windowsComponent, reference string, volume nameMatch) nameMatch {
	if volume == nameDifferent {
		return nameDifferent
	}
	match := volume
	for i := len(components) - 1; i >= 0; i-- {
		at := strings.LastIndexByte(reference, '\\')
		match = min(match, components[i].compare(reference[at+1:]))
		if match == nameDifferent {
			return match
		}
		if at < 0 {
			if i > 0 && volume == nameEquivalent {
				return nameDifferent
			}
			return match
		}
		reference = reference[:at]
	}
	return nameDifferent
}

func windowsVolumeMatch(candidate, reference string) nameMatch {
	if reference == "" {
		return namePossible
	}
	if candidate == reference {
		return nameEquivalent
	}
	return nameDifferent
}

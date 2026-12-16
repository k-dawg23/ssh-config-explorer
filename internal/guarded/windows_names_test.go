package guarded

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func alternateRecord(name string) []byte {
	units := utf16.Encode([]rune(name))
	record := binary.LittleEndian.AppendUint32(nil, uint32(2*len(units)))
	for _, unit := range units {
		record = binary.LittleEndian.AppendUint16(record, unit)
	}
	return record
}

func TestWindowsAliasMetadataDecoding(t *testing.T) {
	available := alternateRecord("CONFIG~1.TXT")
	for _, tc := range []struct {
		label  string
		record []byte
		absent bool
		state  alternateState
	}{
		{"native name", available, false, alternatePresent},
		{"verified absence", nil, true, alternateAbsent},
		{"query failed", nil, false, alternateUnknown},
		{"empty success", make([]byte, 4), false, alternateUnknown},
		{"short header", available[:2], false, alternateUnknown},
		{"truncated name", available[:len(available)-1], false, alternateUnknown},
		{"overlong name", alternateRecord("OVERLONG1.TXT"), false, alternateUnknown},
		{"ambiguous record", append(slices.Clone(available), 0, 0), false, alternateUnknown},
		{"nested path", alternateRecord(`A\B`), false, alternateUnknown},
		{"embedded NUL", alternateRecord("A\x00"), false, alternateUnknown},
		{"unpaired surrogate", []byte{2, 0, 0, 0, 0, 0xd8}, false, alternateUnknown},
	} {
		t.Run(tc.label, func(t *testing.T) {
			name, state := decodeAlternateName(tc.record, tc.absent)
			wantName := ""
			if tc.state == alternatePresent {
				wantName = "CONFIG~1.TXT"
			}
			if state != tc.state || name != wantName {
				t.Fatalf("name %q, state %v", name, state)
			}
		})
	}
}

func TestWindowsAliasResourceComparison(t *testing.T) {
	volume := `\DEVICE\HARDDISKVOLUME3`
	components := []windowsComponent{
		{windowsNames{"Long Directory", "LONGDI~1", alternatePresent}, windowsCaseInsensitive},
		{windowsNames{"Nested Directory", "NESTED~1", alternatePresent}, windowsCaseInsensitive},
		{windowsNames{"Synthetic Resource", "SYNTHE~1", alternatePresent}, windowsCaseInsensitive},
	}
	for _, tc := range []struct {
		label, relative, device string
		expected                nameMatch
	}{
		{"primary reference", `Long Directory\Nested Directory\Synthetic Resource`, volume, nameEquivalent},
		{"short reference", `LONGDI~1\NESTED~1\SYNTHE~1`, volume, nameEquivalent},
		{"mixed reference", `longdi~1\Nested Directory\synthe~1`, volume, nameEquivalent},
		{"disjoint leaf", `LONGDI~1\NESTED~1\CONFIG`, volume, nameDifferent},
		{"disjoint ancestor", `LONGDI~2\NESTED~1\SYNTHE~1`, volume, nameDifferent},
		{"known different volume", `LONGDI~1\NESTED~1\SYNTHE~1`, `\DEVICE\HARDDISKVOLUME7`, nameDifferent},
		{"unknown mapping", `LONGDI~1\NESTED~1\SYNTHE~1`, "", namePossible},
		{"unknown mapping can start below root", `NESTED~1\SYNTHE~1`, "", namePossible},
		{"resolved drive with different depth", `NESTED~1\SYNTHE~1`, volume, nameDifferent},
		{"unknown mapping and disjoint name", `NESTED~1\SYNTHE~2`, "", nameDifferent},
	} {
		t.Run(tc.label, func(t *testing.T) {
			want := tc.expected
			if got := compareWindowsRoute(components, tc.relative, windowsVolumeMatch(volume, tc.device)); got != want {
				t.Fatalf("match %v, want %v", got, want)
			}
		})
	}

	for _, tc := range []struct {
		mode     windowsCaseMode
		expected nameMatch
	}{
		{windowsCaseInsensitive, nameEquivalent},
		{windowsCaseSensitive, namePossible},
		{windowsCaseUnknown, namePossible},
	} {
		if got := compareWindowsName("Verified.conf", "VERIFIED.CONF", tc.mode); got != tc.expected {
			t.Errorf("case mode %v: match %v, want %v", tc.mode, got, tc.expected)
		}
		if got := compareWindowsName("Verified.conf", "Verified.conf", tc.mode); got != nameEquivalent {
			t.Errorf("case mode %v: exact match %v", tc.mode, got)
		}
	}
	if compareWindowsName("résumé", "Résumé", windowsCaseInsensitive) != nameEquivalent ||
		compareWindowsName("résumé", "RÉSUMÉ", windowsCaseInsensitive) != namePossible {
		t.Fatal("non-ASCII equivalence was treated as proven")
	}

	absent := windowsComponent{windowsNames{primary: "No Alternate Name", state: alternateAbsent}, windowsCaseInsensitive}
	unknown := absent
	unknown.names.state = alternateUnknown
	if absent.compare("OTHER~1") != nameDifferent || unknown.compare("OTHER~1") != namePossible ||
		unknown.compare("Another long component") != nameDifferent {
		t.Fatal("verified absence was conflated with missing metadata")
	}
}

func TestWindowsAliasRecognisedNames(t *testing.T) {
	for _, names := range []windowsNames{
		{"authorized_keys", "AUTHOR~1", alternatePresent},
		{"Synthetic Configuration", "ID_ALIAS", alternatePresent},
		{"Synthetic Configuration", "SYNTHE~1.KEY", alternatePresent},
	} {
		err := (windowsCandidateEvidence{names: names}).screenNames()
		statusIs(t, err, ResourceExcluded)
	}
	if err := (windowsCandidateEvidence{names: windowsNames{primary: "config"}}).screenNames(); !errors.Is(err, errAliasUnverified) {
		t.Fatalf("ambiguous name: %v", err)
	}
	if err := (windowsCandidateEvidence{names: windowsNames{primary: "config", state: alternateAbsent}}).screenNames(); err != nil {
		t.Fatalf("legitimate configuration: %v", err)
	}
}

func TestWindowsAliasEvidenceStability(t *testing.T) {
	approved := windowsCandidateEvidence{
		id:    windowsIdentity{volume: 3, fileID: [16]byte{19}},
		names: windowsNames{"Synthetic Configuration", "SYNTHE~1", alternatePresent},
		route: windowsRoute{device: "volume3", primaryPath: "parent", dirs: []windowsDirectoryEvidence{
			{id: windowsIdentity{volume: 3, fileID: [16]byte{5}}, mode: windowsCaseInsensitive},
			{windowsIdentity{volume: 3, fileID: [16]byte{7}}, windowsNames{"Long Directory", "LONGDI~1", alternatePresent}, windowsCaseInsensitive},
		}},
	}
	change := []struct {
		label string
		apply func(*windowsCandidateEvidence)
	}{
		{"leaf alternate", func(e *windowsCandidateEvidence) { e.names.alternate = "SYNTHE~2" }},
		{"leaf primary", func(e *windowsCandidateEvidence) { e.names.primary += " changed" }},
		{"leaf identity", func(e *windowsCandidateEvidence) { e.id.fileID[0]++ }},
		{"directory identity", func(e *windowsCandidateEvidence) { e.route.dirs[1].id.fileID[0]++ }},
		{"directory alternate", func(e *windowsCandidateEvidence) { e.route.dirs[1].names.alternate = "LONGDI~2" }},
		{"directory primary", func(e *windowsCandidateEvidence) { e.route.dirs[1].names.primary += " changed" }},
		{"directory case", func(e *windowsCandidateEvidence) { e.route.dirs[1].mode = windowsCaseSensitive }},
		{"volume identity", func(e *windowsCandidateEvidence) { e.route.dirs[0].id.volume++ }},
		{"device mapping", func(e *windowsCandidateEvidence) { e.route.device = "volume4" }},
		{"query failure", func(e *windowsCandidateEvidence) { e.names.state = alternateUnknown }},
	}
	for _, tc := range change {
		t.Run(tc.label, func(t *testing.T) {
			current := approved
			current.route.dirs = slices.Clone(approved.route.dirs)
			tc.apply(&current)
			if err := current.verify(approved); !errors.Is(err, errAliasChanged) ||
				strings.Contains(guardAccessError(err).Error(), approved.names.primary) {
				t.Fatalf("changed metadata received %v", err)
			}
		})
	}
	if err := approved.verify(approved); err != nil {
		t.Fatal(err)
	}
}

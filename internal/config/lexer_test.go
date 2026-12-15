package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestLexSyntax(t *testing.T) {
	tests := []struct {
		name, input, keyword string
		args                 []string
		code                 string
	}{
		{"spaces", "  HoSt\talpha beta # comment", "host", []string{"alpha", "beta"}, ""},
		{"equals", "User = alice", "user", []string{"alice"}, ""},
		{"quotes", `Option "hello # world" 'two words'`, "option", []string{"hello # world", "two words"}, ""},
		{"escapes", `Option a\ b \"quoted\"`, "option", []string{"a b", `"quoted"`}, ""},
		{"unknown", "FutureOption value", "futureoption", []string{"value"}, ""},
		{"quote", `User "unfinished`, "user", nil, "unterminated_quote"},
		{"escape", `User value\q`, "user", nil, "unsupported_escape"},
		{"missing", "User # comment", "user", nil, "missing_argument"},
		{"equals twice", "User == value", "user", nil, "invalid_syntax"},
		{"encoding", "User \xff", "", nil, "invalid_encoding"},
		{"bom", "\ufeffUser value", "", nil, "unsupported_bom"},
		{"control", "User a\x00b", "", nil, "invalid_control"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Lex(Source{ID: "fixture"}, []byte(tt.input))
			if len(r.Records) != 1 {
				t.Fatalf("records: %#v", r)
			}
			rec := r.Records[0]
			if rec.NormalizedKeyword != tt.keyword || !reflect.DeepEqual(rec.Arguments, tt.args) {
				t.Errorf("record: %#v", rec)
			}
			if tt.code == "" {
				if len(r.Diagnostics) != 0 {
					t.Fatal(r.Diagnostics)
				}
			} else if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != tt.code || !rec.Malformed {
				t.Fatalf("diagnostics: %#v", r)
			}
		})
	}
}
func TestLinesAndDeterminism(t *testing.T) {
	source := Source{ID: "synthetic", IncludeChain: []Location{{Source: "parent", Line: 3}}}
	lf := []byte("# comment\n\nHost one\n  User two\nUnknown three")
	a := Lex(source, lf)
	b := Lex(source, []byte(strings.ReplaceAll(string(lf), "\n", "\r\n")))
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(a, Lex(source, lf)) {
		t.Fatal("inconsistent result")
	}
	for i, line := range []int{3, 4, 5} {
		if a.Records[i].Location.Line != line || a.Records[i].Order != i {
			t.Fatal(a.Records)
		}
	}
	if a.Records[0].Keyword != "Host" || a.Records[2].Raw != "Unknown three" {
		t.Fatal(a.Records)
	}
	source.IncludeChain[0].Line = 99
	if a.Source.IncludeChain[0].Line != 3 {
		t.Fatal("provenance aliased")
	}
}
func TestLimits(t *testing.T) {
	for _, tt := range []struct {
		name, input string
		code        string
		count       int
	}{
		{"exact line", "X " + strings.Repeat("a", MaxLineBytes-2), "", 1},
		{"over line", "X " + strings.Repeat("a", MaxLineBytes-1), "line_too_large", 0},
		{"exact file", strings.Repeat("#"+strings.Repeat("x", 1022)+"\n", 1024), "", 0},
		{"over file", strings.Repeat("x", MaxFileBytes+1), "file_too_large", 0},
		{"record limit", strings.Repeat("X a\n", MaxRecords+1), "record_limit", MaxRecords},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := Lex(Source{ID: "s"}, []byte(tt.input))
			if len(r.Records) != tt.count {
				t.Fatalf("count %d", len(r.Records))
			}
			if tt.code == "" {
				if r.Incomplete || len(r.Diagnostics) > 0 {
					t.Fatal(r.Diagnostics)
				}
			} else if !r.Incomplete || len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != tt.code {
				t.Fatal(r.Diagnostics)
			}
		})
	}
}

func TestInvalidCommentAndProvenance(t *testing.T) {
	r := Lex(Source{ID: "s"}, []byte("# invalid \xff\nHost ok"))
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "invalid_encoding" || r.Diagnostics[0].Location.Line != 1 || len(r.Records) != 1 {
		t.Fatal(r)
	}
	r = Lex(Source{ID: "s", IncludeChain: make([]Location, 17)}, []byte("Host ok"))
	if !r.Incomplete || len(r.Records) != 0 || r.Diagnostics[0].Code != "provenance_limit" {
		t.Fatal(r)
	}
}

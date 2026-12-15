package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestParserScopesAndProvenance(t *testing.T) {
	source := Source{ID: "child", IncludeChain: []Location{{Source: "root", Line: 4}}}
	input := "User global\nInclude first\nHoSt one\nUnknown value\nHost *.example !blocked one\nInclude second third\nMatch exec 'inert command'\nInclude third\nHost one\nPort 22\n"
	got := Parse(Lex(source, []byte(input)))
	want := []ScopeKind{GlobalScope, HostScope, HostScope, MatchScope, HostScope}
	if len(got.Scopes) != len(want) {
		t.Fatal(got.Scopes)
	}
	for i, kind := range want {
		if got.Scopes[i].Kind != kind {
			t.Fatal(got.Scopes)
		}
	}
	if !reflect.DeepEqual(got.Scopes[2].Arguments, []string{"*.example", "!blocked", "one"}) || !reflect.DeepEqual(got.Scopes[3].Arguments, []string{"exec", "inert command"}) {
		t.Fatal(got.Scopes)
	}
	scopes := []int{0, 0, 1, 1, 2, 2, 3, 3, 4, 4}
	for i, d := range got.Directives {
		if d.Scope != scopes[i] || d.Record.Order != i || d.Record.Location != (Location{Source: "child", Line: i + 1}) {
			t.Fatal(d)
		}
	}
	if !got.Directives[1].Include || !got.Directives[5].Include || !got.Directives[7].Include || got.Directives[3].Record.Keyword != "Unknown" || got.Directives[2].Record.Keyword != "HoSt" {
		t.Fatal(got.Directives)
	}
	if !got.Uncertain || got.Incomplete || len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != "unsupported_match" || !reflect.DeepEqual(got.Source, source) {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(got, Parse(Lex(source, []byte(input)))) {
		t.Fatal("nondeterministic")
	}
	source.IncludeChain[0].Line = 99
	if got.Source.IncludeChain[0].Line != 4 {
		t.Fatal("aliased provenance")
	}
}

func TestParserMalformedBoundaries(t *testing.T) {
	for _, bad := range []string{"Host", `Host ""`, "Host !", `Include ""`, `Match "unfinished`, "\xff invalid"} {
		t.Run(bad, func(t *testing.T) {
			got := Parse(Lex(Source{ID: "synthetic"}, []byte("User first\n"+bad+"\nUser uncertain\nHost restored\nUser scoped\n")))
			if !got.Uncertain || len(got.Diagnostics) == 0 || got.Scopes[got.Directives[1].Scope].Kind != UncertainScope || got.Scopes[got.Directives[2].Scope].Kind != UncertainScope || got.Scopes[got.Directives[4].Scope].Kind != HostScope {
				t.Fatal(got)
			}
		})
	}
}

func TestParserIncompleteAndLexerDiagnostics(t *testing.T) {
	input := Lex(Source{ID: "s"}, []byte("Host good\nUser ok\n"+strings.Repeat("x", MaxLineBytes+1)))
	got := Parse(input)
	if !got.Incomplete || !got.Uncertain || !reflect.DeepEqual(got.Diagnostics, input.Diagnostics) || len(got.Directives) != 2 {
		t.Fatal(got)
	}
	comment := Parse(Lex(Source{ID: "s"}, []byte("# \xff\nUser value")))
	if !comment.Uncertain || len(comment.Diagnostics) != 1 {
		t.Fatal(comment)
	}
}

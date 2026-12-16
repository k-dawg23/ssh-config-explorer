// Package config models and lexes supplied SSH configuration text without I/O.
package config

import (
	"bytes"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxFileBytes = 1 << 20
const MaxLineBytes = 64 << 10
const MaxRecords = 50000
const MaxIncludeDepth = 16

type SourceID string

// Source identifies a supplied file and the Include sites leading to this occurrence.
type Source struct {
	ID           SourceID
	IncludeChain []Location
}
type Location struct {
	Source SourceID
	Line   int
}
type Severity string

const (
	Info    Severity = "info"
	Warning Severity = "warning"
	Error   Severity = "error"
)

type Diagnostic struct {
	Code     string
	Severity Severity
	Location Location
	Message  string
}

// Record retains the physical source, including malformed or unknown directives.
// Classification and scope are deliberately deferred to later stages.
type Record struct {
	Location          Location
	Order             int
	Raw               string
	Keyword           string
	NormalizedKeyword string
	Arguments         []string
	Malformed         bool
}
type Result struct {
	Source      Source
	Records     []Record
	Diagnostics []Diagnostic
	Incomplete  bool
}

// Lex processes a single supplied file. Limits include source bytes and all
// non-comment records. Incomplete results retain only preceding complete lines.
func Lex(source Source, content []byte) Result {
	scan := newSourceScanner(source, content)
	result := Result{Source: scan.source}
	for {
		record, diagnostic := scan.next(len(result.Records) < MaxRecords)
		if diagnostic != nil {
			result.Diagnostics = append(result.Diagnostics, *diagnostic)
		}
		if record != nil {
			result.Records = append(result.Records, *record)
		}
		if record == nil && diagnostic == nil {
			result.Incomplete = scan.incomplete
			return result
		}
	}
}

type sourceScanner struct {
	source     Source
	remaining  []byte
	line       int
	order      int
	incomplete bool
	initial    *Diagnostic
}

func newSourceScanner(source Source, content []byte) sourceScanner {
	scan := sourceScanner{source: Source{ID: source.ID}, remaining: content}
	if len(source.IncludeChain) > MaxIncludeDepth {
		_, scan.initial = scan.stop("provenance_limit", 1, "Include provenance exceeds the 16 edge limit.")
		return scan
	}
	scan.source.IncludeChain = append([]Location(nil), source.IncludeChain...)
	if len(content) > MaxFileBytes {
		_, scan.initial = scan.stop("file_too_large", 1, "Source exceeds the 1 MiB limit.")
	}
	return scan
}

func (s *sourceScanner) stop(code string, line int, message string) (*Record, *Diagnostic) {
	s.remaining = nil
	s.incomplete = true
	return nil, &Diagnostic{code, Error, Location{s.source.ID, line}, message}
}

// next inspects blank and comment lines without using directive capacity.
// A directive is only materialised when the load has capacity to visit it.
func (s *sourceScanner) next(available bool) (*Record, *Diagnostic) {
	if s.initial != nil {
		diagnostic := s.initial
		s.initial = nil
		return nil, diagnostic
	}
	for len(s.remaining) > 0 {
		line, remaining := takeLine(s.remaining)
		s.remaining = remaining
		s.line++
		loc := Location{s.source.ID, s.line}
		if len(line) > MaxLineBytes {
			return s.stop("line_too_large", s.line, "Physical line exceeds the 64 KiB limit.")
		}
		trimmed := bytes.TrimLeft(line, " \t")
		if len(trimmed) == 0 || trimmed[0] == '#' {
			if code, message := validateLine(line); code != "" {
				return nil, &Diagnostic{code, Error, loc, message}
			}
			continue
		}
		if !available {
			return s.stop("record_limit", s.line, "Source exceeds the directive record limit.")
		}
		record := &Record{Location: loc, Order: s.order, Raw: string(line)}
		s.order++
		if code, message := lexLine(record, line); code != "" {
			record.Malformed = true
			return record, &Diagnostic{code, Error, loc, message}
		}
		return record, nil
	}
	return nil, nil
}

func takeLine(content []byte) (line, remaining []byte) {
	line, remaining, terminated := bytes.Cut(content, []byte{'\n'})
	if terminated && len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, remaining
}

func validateLine(line []byte) (string, string) {
	if !utf8.Valid(line) {
		return "invalid_encoding", "Source line is not valid UTF-8."
	}
	if strings.ContainsRune(string(line), '\ufeff') {
		return "unsupported_bom", "A byte order mark is unsupported."
	}
	for _, r := range string(line) {
		if unicode.IsControl(r) && r != '\t' {
			return "invalid_control", "Source line contains an unsupported control character."
		}
	}
	return "", ""
}

func lexLine(rec *Record, line []byte) (string, string) {
	if code, message := validateLine(line); code != "" {
		return code, message
	}
	s := string(line)
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	begin := i
	for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '=' && s[i] != '#' {
		i++
	}
	rec.Keyword = s[begin:i]
	rec.NormalizedKeyword = strings.ToLower(rec.Keyword)
	if rec.Keyword == "" {
		return "invalid_syntax", "Directive keyword is missing."
	}
	// Keyword punctuation is not interpreted as syntax.
	for _, c := range rec.Keyword {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "invalid_keyword", "Directive keyword contains unsupported characters."
		}
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < len(s) && s[i] == '=' {
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i < len(s) && s[i] == '=' {
			return "invalid_syntax", "Multiple keyword separators are unsupported."
		}
	}
	nativePaths := runtime.GOOS == "windows" && nativePathDirective(rec.NormalizedKeyword)
	for i < len(s) && s[i] != '#' {
		var b strings.Builder
		var quote byte
		started := false
		for i < len(s) {
			c := s[i]
			if quote == 0 && (c == ' ' || c == '\t' || c == '#') {
				break
			}
			started = true
			if c == '\\' && !nativePaths {
				i++
				if i == len(s) {
					return "unsupported_escape", "Trailing escape or continuation is unsupported."
				}
				c = s[i]
				if c != '\'' && c != '"' && c != ' ' && c != '\t' {
					return "unsupported_escape", "Escape form is unsupported."
				}
				b.WriteByte(c)
				i++
				continue
			}
			if c == '\'' || c == '"' {
				if quote == 0 {
					quote = c
					i++
					continue
				}
				if quote == c {
					quote = 0
					i++
					continue
				}
			}
			b.WriteByte(c)
			i++
		}
		if quote != 0 {
			return "unterminated_quote", "Quoted argument is not terminated."
		}
		if started {
			rec.Arguments = append(rec.Arguments, b.String())
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	if len(rec.Arguments) == 0 {
		return "missing_argument", "Directive has no argument."
	}
	return "", ""
}

// Package config models and lexes supplied SSH configuration text without I/O.
package config

import (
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
	result := Result{Source: Source{ID: source.ID}}
	add := func(code string, line int, message string) {
		result.Diagnostics = append(result.Diagnostics, Diagnostic{code, Error, Location{source.ID, line}, message})
	}
	if len(source.IncludeChain) > MaxIncludeDepth {
		add("provenance_limit", 1, "Include provenance exceeds the 16 edge limit.")
		result.Incomplete = true
		return result
	}
	result.Source.IncludeChain = append([]Location(nil), source.IncludeChain...)
	if len(content) > MaxFileBytes {
		add("file_too_large", 1, "Source exceeds the 1 MiB limit.")
		result.Incomplete = true
		return result
	}
	lineNo := 1
	for start := 0; start < len(content); lineNo++ {
		end := start
		for end < len(content) && content[end] != '\n' {
			end++
		}
		line := content[start:end]
		if end < len(content) && len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) > MaxLineBytes {
			add("line_too_large", lineNo, "Physical line exceeds the 64 KiB limit.")
			result.Incomplete = true
			break
		}
		trimmed := strings.TrimLeft(string(line), " \t")
		if trimmed == "" || trimmed[0] == '#' {
			if code, message := validateLine(line); code != "" {
				add(code, lineNo, message)
			}
		} else {
			if len(result.Records) == MaxRecords {
				add("record_limit", lineNo, "Source exceeds the directive record limit.")
				result.Incomplete = true
				break
			}
			rec := Record{Location: Location{source.ID, lineNo}, Order: len(result.Records), Raw: string(line)}
			code, message := lexLine(&rec, line)
			if code != "" {
				rec.Malformed = true
				add(code, lineNo, message)
			}
			result.Records = append(result.Records, rec)
		}
		if end == len(content) {
			break
		}
		start = end + 1
	}
	return result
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
			if c == '\\' && !(runtime.GOOS == "windows" && rec.NormalizedKeyword == "include") {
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

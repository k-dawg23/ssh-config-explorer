package config

// ScopeKind identifies the structural context of a directive. Match conditions
// are retained as data and are never evaluated by this parser.
type ScopeKind string

const (
	GlobalScope    ScopeKind = "global"
	HostScope      ScopeKind = "host"
	MatchScope     ScopeKind = "match"
	UncertainScope ScopeKind = "uncertain"
)

// Scope is one occurrence of a scope boundary. Declaration is nil for global
// scope. A Match scope is structurally known but its activity is always unknown.
type Scope struct {
	Kind        ScopeKind
	Declaration *Record
	Arguments   []string
}

// Directive associates an original lexer record with an index in Scopes.
// Include is a structural marker only; its arguments remain in Record.
type Directive struct {
	Record  Record
	Scope   int
	Include bool
}

type Configuration struct {
	Source      Source
	Scopes      []Scope
	Directives  []Directive
	Diagnostics []Diagnostic
	Incomplete  bool
	Uncertain   bool
}

// Parse consumes lexer output without performing I/O or evaluating conditions.
// Malformed records can conceal a scope boundary; their context and subsequent
// context remain uncertain until another valid boundary is encountered.
func Parse(input Result) Configuration {
	out := Configuration{
		Source:      Source{ID: input.Source.ID, IncludeChain: append([]Location(nil), input.Source.IncludeChain...)},
		Scopes:      []Scope{{Kind: GlobalScope}},
		Diagnostics: append([]Diagnostic(nil), input.Diagnostics...),
		Incomplete:  input.Incomplete,
		Uncertain:   input.Incomplete || len(input.Diagnostics) != 0,
	}
	current := 0
	for _, record := range input.Records {
		out.Directives = append(out.Directives, out.parseRecord(record, &current))
	}
	return out
}

// Visit processes admitted text in encounter order. The caller can walk an
// Include synchronously before scanning the next parent directive. Available
// is consulted for every directive so nested visits share the same budget.
// If the caller stops the scan, Visit returns the first unscanned line, if any.
func Visit(source Source, content []byte, available func() bool, emit func(*Directive, *Scope, []Diagnostic, bool) bool) Location {
	scan := newSourceScanner(source, content)
	out := Configuration{Scopes: []Scope{{Kind: GlobalScope}}}
	current := 0
	for {
		record, diagnostic := scan.next(available())
		if record == nil && diagnostic == nil {
			return Location{}
		}
		out.Diagnostics = nil
		if diagnostic != nil {
			out.Diagnostics = append(out.Diagnostics, *diagnostic)
		}
		var directive *Directive
		var scope *Scope
		if record != nil {
			oldScope := current
			parsed := out.parseRecord(*record, &current)
			directive = &parsed
			if current != oldScope {
				scope = &out.Scopes[current]
			}
		}
		if !emit(directive, scope, out.Diagnostics, scan.incomplete) {
			if len(scan.remaining) != 0 {
				return Location{Source: source.ID, Line: scan.line + 1}
			}
			return Location{}
		}
	}
}

func (out *Configuration) parseRecord(original Record, current *int) Directive {
	rec := original
	rec.Arguments = append([]string(nil), original.Arguments...)
	boundary := rec.NormalizedKeyword == "host" || rec.NormalizedKeyword == "match"
	invalid := rec.Malformed
	if boundary && !invalid {
		for _, arg := range rec.Arguments {
			if arg == "" || (rec.NormalizedKeyword == "host" && arg == "!") {
				invalid = true
			}
		}
		if len(rec.Arguments) == 0 {
			invalid = true
		}
		if invalid {
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"invalid_scope", Error, rec.Location, "Scope declaration has an empty or invalid argument."})
		}
	}
	if rec.NormalizedKeyword == "include" && !invalid {
		for _, arg := range rec.Arguments {
			if arg == "" {
				invalid = true
				out.Diagnostics = append(out.Diagnostics, Diagnostic{"invalid_include", Error, rec.Location, "Include has an empty argument."})
				break
			}
		}
	}
	if invalid {
		rec.Malformed = true
		out.Uncertain = true
		out.Scopes = append(out.Scopes, Scope{Kind: UncertainScope})
		*current = len(out.Scopes) - 1
	} else if boundary {
		kind := HostScope
		if rec.NormalizedKeyword == "match" {
			kind = MatchScope
			out.Uncertain = true
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"unsupported_match", Warning, rec.Location, "Match conditions are retained but not evaluated."})
		}
		declaration := rec
		declaration.Arguments = append([]string(nil), rec.Arguments...)
		out.Scopes = append(out.Scopes, Scope{Kind: kind, Declaration: &declaration, Arguments: append([]string(nil), rec.Arguments...)})
		*current = len(out.Scopes) - 1
	}
	return Directive{Record: rec, Scope: *current, Include: rec.NormalizedKeyword == "include"}
}

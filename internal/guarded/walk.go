package guarded

import "github.com/k-dawg23/ssh-config-explorer/internal/config"

// Occurrence identifies one visit, including revisits to the same native file.
// Parent is -1 for the root. InheritedScope indexes the walk's structural scopes.
type Occurrence struct {
	Source         config.Source
	Parent         int
	InheritedScope int
}

type WalkDirective struct {
	config.Directive
	Occurrence int
}

type WalkDiagnostic struct {
	config.Diagnostic
	Occurrence int
}

type IncludeExpansion struct {
	Occurrence int
	Origin     config.Location
	Argument   string
	Expansion
}

// WalkResult preserves directive order and the lexical context of each
// occurrence. Scope references describe structure and leave activity unevaluated.
type WalkResult struct {
	Occurrences []Occurrence
	Scopes      []config.Scope
	Directives  []WalkDirective
	Diagnostics []WalkDiagnostic
	Includes    []IncludeExpansion
	Incomplete  bool
	Uncertain   bool
}

// Walk is the production entry point. It verifies the root but cannot admit
// a source until classification is implemented.
func (d *Discovery) Walk(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review) WalkResult {
	return d.walk(root, req, directories, files, nil)
}

func (d *Discovery) walk(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review,
	supplied func(config.Source) config.Configuration) WalkResult {
	w := includeWalk{
		discovery: d, directories: directories, files: files, supplied: supplied,
		result: WalkResult{Scopes: []config.Scope{{Kind: config.GlobalScope}}},
	}
	if req.Origin != (config.Location{}) || req.Directory != (Review{}) {
		w.diagnostic(-1, config.Location{Source: config.SourceID(req.Path), Line: 1},
			string(InvalidRequest), "The walk requires the explicitly selected root.")
		return w.result
	}
	w.visit(root, Candidate{Request: req}, -1, 0, nil)
	return w.result
}

type includeWalk struct {
	discovery   *Discovery
	directories map[string]Review
	files       map[FileRequest]Review
	supplied    func(config.Source) config.Configuration
	stack       []identity
	stopped     bool
	result      WalkResult
}

func (w *includeWalk) diagnostic(occurrence int, origin config.Location, code, message string) {
	w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{
		Diagnostic: config.Diagnostic{Code: code, Severity: config.Warning, Location: origin, Message: message},
		Occurrence: occurrence,
	})
	w.result.Incomplete = true
	w.result.Uncertain = true
}

func (w *includeWalk) visit(ticket Review, candidate Candidate, parent, inherited int, chain []config.Location) {
	req := candidate.Request
	origin := req.Origin
	if parent == -1 {
		origin = config.Location{Source: config.SourceID(req.Path), Line: 1}
	}
	source := config.Source{ID: config.SourceID(req.Path), IncludeChain: chain}
	var id identity
	if ticket == (Review{}) && parent != -1 {
		w.diagnostic(parent, origin, "include_file_consent", "Include requires an individual file decision.")
		return
	}
	err := w.discovery.session.withApprovedFile(ticket, req, w.discovery.accounting, func(file *approval, _ string) error {
		id = file.file
		if candidate.id != (identity{}) && candidate.id != id {
			return &AccessError{Status: Invalidated}
		}
		if w.supplied == nil {
			return &AccessError{Status: ClassificationUnavailable}
		}
		return nil
	})
	if err != nil {
		status := GuardRejected
		if access, ok := err.(*AccessError); ok {
			status = access.Status
		}
		w.diagnostic(parent, origin, string(status), "Configuration source is unresolved under the current file decision.")
		w.stopped = status == BudgetExhausted
		return
	}
	for _, ancestor := range w.stack {
		if ancestor == id {
			w.diagnostic(parent, origin, "include_cycle", "Include returns to a file already on the active ancestry.")
			return
		}
	}
	parsed := w.supplied(source)
	occurrence := len(w.result.Occurrences)
	w.result.Occurrences = append(w.result.Occurrences, Occurrence{source, parent, inherited})
	w.result.Incomplete = w.result.Incomplete || parsed.Incomplete
	w.result.Uncertain = w.result.Uncertain || parsed.Uncertain || parsed.Incomplete
	for _, diag := range parsed.Diagnostics {
		w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{diag, occurrence})
	}

	w.stack = append(w.stack, id)
	defer func() { w.stack = w.stack[:len(w.stack)-1] }()
	scopes := []int{inherited}
	for _, directive := range parsed.Directives {
		if w.stopped {
			return
		}
		if len(w.result.Directives) == config.MaxRecords {
			w.diagnostic(occurrence, directive.Record.Location, "directive_limit", "The load's directive record limit is exhausted.")
			w.stopped = true
			return
		}
		if directive.Scope >= len(scopes) {
			scopes = append(scopes, len(w.result.Scopes))
			w.result.Scopes = append(w.result.Scopes, parsed.Scopes[directive.Scope])
		}
		directive.Scope = scopes[directive.Scope]
		w.result.Directives = append(w.result.Directives, WalkDirective{directive, occurrence})
		if directive.Include {
			w.include(occurrence, source, directive)
		}
	}
}

func (w *includeWalk) include(occurrence int, source config.Source, directive config.Directive) {
	origin := directive.Record.Location
	if directive.Record.Malformed {
		w.diagnostic(occurrence, origin, "include_malformed", "Malformed Include could conceal configuration directives.")
		return
	}
	if len(source.IncludeChain) >= config.MaxIncludeDepth {
		w.diagnostic(occurrence, origin, "include_depth_limit", "Include exceeds the 16-edge ancestry limit.")
		return
	}
	chain := append(append([]config.Location(nil), source.IncludeChain...), origin)
	for _, argument := range directive.Record.Arguments {
		expansion := w.discovery.discover(argument, origin, w.directories, w.supplied != nil)
		w.result.Includes = append(w.result.Includes, IncludeExpansion{occurrence, origin, argument, expansion})
		for _, diag := range expansion.Diagnostics {
			w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{diag, occurrence})
		}
		w.result.Incomplete = w.result.Incomplete || expansion.Incomplete
		w.result.Uncertain = w.result.Uncertain || expansion.Incomplete
		if expansion.stopped {
			w.stopped = true
			return
		}
		for _, candidate := range expansion.Candidates {
			w.visit(w.files[candidate.Request], candidate, occurrence, directive.Scope, chain)
			if w.stopped {
				return
			}
		}
	}
}

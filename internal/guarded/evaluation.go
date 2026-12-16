package guarded

import (
	"github.com/k-dawg23/ssh-config-explorer/internal/config"
	"github.com/k-dawg23/ssh-config-explorer/internal/evaluator"
)

// EvaluationInput translates admitted walk occurrences into pure evaluator
// events. Incompleteness without a precise position is conservatively placed
// before all records; this can make a known winner provisional.
func (w WalkResult) EvaluationInput(host string) []evaluator.Event {
	events := make([]evaluator.Event, 0, len(w.Directives)+1)
	type key struct {
		occurrence int
		location   config.Location
	}
	includeSites := map[key]bool{}
	for _, directive := range w.Directives {
		if directive.Include {
			includeSites[key{directive.Occurrence, directive.Record.Location}] = true
		}
	}
	missing := map[key]bool{}
	unknownPosition := false
	for _, diagnostic := range w.Diagnostics {
		if diagnostic.Code == "unsupported_match" {
			continue
		}
		site := key{diagnostic.Occurrence, diagnostic.Location}
		if includeSites[site] {
			missing[site] = true
		} else {
			unknownPosition = true
		}
	}
	for _, expansion := range w.Includes {
		if expansion.Incomplete {
			missing[key{expansion.Occurrence, expansion.Origin}] = true
		}
	}
	if w.Incomplete && len(missing) == 0 {
		unknownPosition = true
	}
	if w.Uncertain && len(w.Diagnostics) == 0 && len(missing) == 0 {
		unknownPosition = true
	}
	if unknownPosition {
		events = append(events, evaluator.Event{Missing: true, Scope: config.Scope{Kind: config.GlobalScope}})
	}
	gates := map[key]evaluator.Activity{}
	occurrenceGate := map[int]evaluator.Activity{}
	for i, occ := range w.Occurrences {
		if occ.Parent < 0 {
			occurrenceGate[i] = evaluator.Active
			continue
		}
		if len(occ.Source.IncludeChain) == 0 {
			occurrenceGate[i] = evaluator.Unknown
			continue
		}
		gate, ok := gates[key{occ.Parent, occ.Source.IncludeChain[len(occ.Source.IncludeChain)-1]}]
		// Parents' directives are processed below, not at occurrence allocation time.
		if ok {
			occurrenceGate[i] = gate
		}
	}
	for _, d := range w.Directives {
		gate, ok := occurrenceGate[d.Occurrence]
		if !ok {
			if d.Occurrence < 0 || d.Occurrence >= len(w.Occurrences) {
				gate = evaluator.Unknown
			} else {
				occ := w.Occurrences[d.Occurrence]
				if occ.Parent < 0 {
					gate = evaluator.Active
				} else if len(occ.Source.IncludeChain) > 0 {
					gate, ok = gates[key{occ.Parent, occ.Source.IncludeChain[len(occ.Source.IncludeChain)-1]}]
					if !ok {
						gate = evaluator.Unknown
					}
				} else {
					gate = evaluator.Unknown
				}
			}
			occurrenceGate[d.Occurrence] = gate
		}
		scope := config.Scope{Kind: config.UncertainScope}
		if d.Scope >= 0 && d.Scope < len(w.Scopes) {
			scope = w.Scopes[d.Scope]
		}
		source := config.Source{}
		if d.Occurrence >= 0 && d.Occurrence < len(w.Occurrences) {
			source = w.Occurrences[d.Occurrence].Source
		}
		ev := evaluator.Event{Record: d.Record, Scope: scope, Source: source, Enclosing: gate}
		events = append(events, ev)
		if d.Include {
			gates[key{d.Occurrence, d.Record.Location}] = evaluator.ScopeActivity(host, scope, gate)
			if missing[key{d.Occurrence, d.Record.Location}] {
				events = append(events, evaluator.Event{Missing: true, Scope: scope, Enclosing: gate})
			}
		}
	}
	return events
}

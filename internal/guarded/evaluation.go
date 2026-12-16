package guarded

import (
	"github.com/k-dawg23/ssh-config-explorer/internal/config"
	"github.com/k-dawg23/ssh-config-explorer/internal/evaluator"
)

// EvaluationInput interleaves admitted directives and traversal issues in
// encounter order, then resolves each occurrence's enclosing Include activity.
func (w WalkResult) EvaluationInput(host string) []evaluator.Event {
	events := make([]evaluator.Event, 0, len(w.Directives)+len(w.issues))
	if w.Incomplete && len(w.issues) == 0 {
		// A summary without any position evidence could precede every record.
		events = append(events, evaluator.Event{Missing: true, Scope: config.Scope{Kind: config.GlobalScope}})
	}
	type site struct {
		occurrence int
		location   config.Location
	}
	includeActivity := map[site]evaluator.Activity{}
	occurrenceActivity := map[int]evaluator.Activity{}
	event := func(occurrence, scope int, record config.Record) evaluator.Event {
		ev := evaluator.Event{
			Record: record, Scope: config.Scope{Kind: config.UncertainScope},
			Source: config.Source{ID: record.Location.Source}, Enclosing: evaluator.Unknown,
		}
		if scope >= 0 && scope < len(w.Scopes) {
			ev.Scope = w.Scopes[scope]
		}
		if occurrence == -1 {
			ev.Enclosing = evaluator.Active
		} else if occurrence >= 0 && occurrence < len(w.Occurrences) {
			occ := w.Occurrences[occurrence]
			ev.Source = occ.Source
			gate, ok := occurrenceActivity[occurrence]
			if !ok {
				gate = evaluator.Unknown
				if occ.Parent < 0 {
					gate = evaluator.Active
				} else if chain := occ.Source.IncludeChain; len(chain) != 0 {
					if activity, found := includeActivity[site{occ.Parent, chain[len(chain)-1]}]; found {
						gate = activity
					}
				}
				occurrenceActivity[occurrence] = gate
			}
			ev.Enclosing = gate
		}
		return ev
	}

	issues := w.issues
	emitIssues := func(before int) {
		for len(issues) != 0 && issues[0].before == before {
			issue := issues[0]
			ev := event(issue.occurrence, issue.scope, config.Record{Location: issue.location})
			ev.Missing = issue.kind == missingInput
			ev.Invalid = issue.kind != missingInput
			ev.Incomplete = issue.kind == incompleteRefresh
			events = append(events, ev)
			issues = issues[1:]
		}
	}
	for i, directive := range w.Directives {
		emitIssues(i)
		ev := event(directive.Occurrence, directive.Scope, directive.Record)
		events = append(events, ev)
		if directive.Include {
			includeActivity[site{directive.Occurrence, directive.Record.Location}] = evaluator.ScopeActivity(host, ev.Scope, ev.Enclosing)
		}
	}
	emitIssues(len(w.Directives))
	return events
}

package guarded

import (
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
	"github.com/k-dawg23/ssh-config-explorer/internal/evaluator"
)

func TestEvaluationInputIncludeScopeAndProvenance(t *testing.T) {
	root := config.Source{ID: "root"}
	loc := config.Location{Source: "root", Line: 2}
	child := config.Source{ID: "child", IncludeChain: []config.Location{loc}}
	w := WalkResult{
		Occurrences: []Occurrence{{Source: root, Parent: -1}, {Source: child, Parent: 0}},
		Scopes:      []config.Scope{{Kind: config.GlobalScope}, {Kind: config.HostScope, Arguments: []string{"other"}}, {Kind: config.HostScope, Arguments: []string{"demo"}}},
		Directives: []WalkDirective{
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "include", Location: loc}, Scope: 1, Include: true}, Occurrence: 0},
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "user", Arguments: []string{"child"}}, Scope: 2}, Occurrence: 1},
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "user", Arguments: []string{"parent"}}, Scope: 2}, Occurrence: 0},
		},
	}
	r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	if r.Values["user"].Value != "parent" {
		t.Fatalf("inactive child: %+v", r)
	}
	w.Scopes[1].Arguments = []string{"demo"}
	r = evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	v := r.Values["user"]
	if v.Value != "child" || v.Source.ID != "child" || len(v.Source.IncludeChain) != 1 {
		t.Fatalf("active child: %+v", v)
	}
	w.Incomplete = true
	r = evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	if !r.Values["user"].Unresolved {
		t.Fatal("incomplete walk must be provisional")
	}
}

func TestEvaluationInputUnresolvedIncludeOrder(t *testing.T) {
	loc := config.Location{Source: "root", Line: 2}
	user := WalkDirective{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "user", Arguments: []string{"known"}}}}
	include := WalkDirective{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "include", Location: loc}, Include: true}}
	w := WalkResult{Occurrences: []Occurrence{{Source: config.Source{ID: "root"}, Parent: -1}}, Scopes: []config.Scope{{Kind: config.GlobalScope}}, Incomplete: true,
		Diagnostics: []WalkDiagnostic{{Diagnostic: config.Diagnostic{Location: loc, Code: "include_unresolved"}}}}
	w.Directives = []WalkDirective{user, include}
	if v := evaluator.Evaluate("demo", w.EvaluationInput("demo")).Values["user"]; v.Unresolved {
		t.Fatalf("earlier winner: %+v", v)
	}
	w.Directives = []WalkDirective{include, user}
	if v := evaluator.Evaluate("demo", w.EvaluationInput("demo")).Values["user"]; !v.Unresolved {
		t.Fatalf("later winner: %+v", v)
	}
}

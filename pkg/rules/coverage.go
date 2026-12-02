package rules

import (
	"sort"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/filter/fields"
)

// RuleCoverage describes which events one loaded rule can fire on. A host
// agent compares it against the events the sensor actually delivers, so a
// rule that is loaded but can never fire is reported instead of being
// silently counted as loaded (lanbleed/sec-tool#1176).
type RuleCoverage struct {
	ID   string
	Name string
	// Events are the event type names (evt.name) the rule references.
	Events []string
	// Categories are the event category names (evt.category) the rule
	// references.
	Categories []string
	// Unresolved are evt.name/evt.category values that name no known event
	// type or category. They can never match.
	Unresolved []string
	// Sequence is true for sequence rules.
	Sequence bool
	// Discarded is true when the engine dropped the rule at compile time
	// because it has no evt.name/evt.category condition.
	Discarded bool
}

// Unreachable reports whether the rule can never fire regardless of the
// event stream: it was discarded by the engine, or every event name and
// category it references is unknown.
func (c RuleCoverage) Unreachable() bool {
	if c.Discarded {
		return true
	}
	return len(c.Events) == 0 && len(c.Categories) == 0 && len(c.Unresolved) > 0
}

// newRuleCoverage derives the coverage of one compiled rule from the
// evt.name/evt.category values of its condition (macros expanded).
func newRuleCoverage(c *config.FilterConfig, f filter.Filter, discarded bool) RuleCoverage {
	cov := RuleCoverage{ID: c.ID, Name: c.Name, Sequence: f.IsSequence(), Discarded: discarded}
	seenEvents := map[string]bool{}
	seenCats := map[string]bool{}
	seenBad := map[string]bool{}
	for name, values := range f.GetStringFields() {
		for _, v := range values {
			switch name {
			case fields.EvtName:
				typ, ok := event.ParseType(v)
				if !ok {
					seenBad[v] = true
					continue
				}
				seenEvents[typ.String()] = true
			case fields.EvtCategory:
				cat, ok := event.ParseCategory(v)
				if !ok {
					seenBad[v] = true
					continue
				}
				seenCats[cat.String()] = true
			}
		}
	}
	cov.Events = sortedKeys(seenEvents)
	cov.Categories = sortedKeys(seenCats)
	cov.Unresolved = sortedKeys(seenBad)
	return cov
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Coverage returns the coverage of every rule compiled by the last Compile,
// sorted by rule ID. The result is a copy.
func (e *Engine) Coverage() []RuleCoverage {
	out := make([]RuleCoverage, len(e.coverage))
	copy(out, e.coverage)
	return out
}

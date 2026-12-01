package rules

import (
	"reflect"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/filter/fields"
)

// fieldsFilter is a filter stand-in that only answers the questions the
// coverage derivation asks.
type fieldsFilter struct {
	filter.Filter
	fields map[fields.Field][]string
	seq    bool
}

func (f fieldsFilter) GetStringFields() map[fields.Field][]string { return f.fields }
func (f fieldsFilter) IsSequence() bool                           { return f.seq }

func TestNewRuleCoverageResolvesNamesAndCategories(t *testing.T) {
	c := &config.FilterConfig{ID: "r1", Name: "rule one"}
	f := fieldsFilter{fields: map[fields.Field][]string{
		fields.EvtName:     {"CreateFile", "CreateFile", "NoSuchEvent"},
		fields.EvtCategory: {"registry", "nosuchcategory"},
		fields.FilePath:    {`C:\ignored`},
	}}
	cov := newRuleCoverage(c, f, false)
	if cov.ID != "r1" || cov.Name != "rule one" {
		t.Fatalf("identity = %q/%q", cov.ID, cov.Name)
	}
	if !reflect.DeepEqual(cov.Events, []string{"CreateFile"}) {
		t.Fatalf("Events = %v", cov.Events)
	}
	if !reflect.DeepEqual(cov.Categories, []string{"registry"}) {
		t.Fatalf("Categories = %v", cov.Categories)
	}
	if !reflect.DeepEqual(cov.Unresolved, []string{"NoSuchEvent", "nosuchcategory"}) {
		t.Fatalf("Unresolved = %v", cov.Unresolved)
	}
	if cov.Unreachable() {
		t.Fatal("a rule with a resolvable event must not be unreachable")
	}
}

func TestRuleCoverageUnreachable(t *testing.T) {
	onlyUnknown := newRuleCoverage(&config.FilterConfig{ID: "u"}, fieldsFilter{fields: map[fields.Field][]string{
		fields.EvtName: {"NoSuchEvent"},
	}}, false)
	if !onlyUnknown.Unreachable() {
		t.Fatal("a rule naming only unknown events can never fire")
	}
	discarded := newRuleCoverage(&config.FilterConfig{ID: "d"}, fieldsFilter{fields: map[fields.Field][]string{
		fields.FilePath: {`C:\x`},
	}}, true)
	if !discarded.Unreachable() {
		t.Fatal("a rule the engine discarded can never fire")
	}
	seq := newRuleCoverage(&config.FilterConfig{ID: "s"}, fieldsFilter{seq: true, fields: map[fields.Field][]string{
		fields.EvtName: {"CreateProcess", "CreateFile"},
	}}, false)
	if !seq.Sequence || seq.Unreachable() {
		t.Fatalf("sequence coverage = %+v", seq)
	}
}

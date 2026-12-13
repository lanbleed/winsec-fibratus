package event

import "testing"

// GetTypesInfo filters and sorts event metadata for listing. It must work on
// a copy: sorting table[:] in place reorders the global table that
// Type.String and ParseType index into (sec-tool#1341).
func TestGetTypesInfoLeavesTableIntact(t *testing.T) {
	before := make(map[Type]string)
	for _, typ := range AllTypes() {
		before[typ] = typ.String()
	}
	if len(GetTypesInfo()) == 0 {
		t.Fatal("GetTypesInfo returned nothing")
	}
	for typ, name := range before {
		if got := typ.String(); got != name {
			t.Fatalf("type %d renamed by GetTypesInfo: %q -> %q", typ, name, got)
		}
		if name == "" {
			continue
		}
		if parsed, ok := ParseType(name); !ok || parsed != typ {
			t.Fatalf("ParseType(%q) = %d,%v after GetTypesInfo, want %d", name, parsed, ok, typ)
		}
	}
}

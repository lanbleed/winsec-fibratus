//go:build windows

package probe

import (
	"errors"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/filter"
)

// A runtime capture error must reach the embedder's observer (pkg/agent wires
// it to OnError), in addition to being logged. Filtered-out events are not
// failures and must not be reported.
func TestReportErrorInvokesHandler(t *testing.T) {
	var got []error
	p := &Probe{}
	p.SetErrorHandler(func(err error) { got = append(got, err) })

	want := errors.New("capture channel broken")
	p.reportError(want)
	if len(got) != 1 || got[0] != want {
		t.Fatalf("handler got %v, want the capture error", got)
	}

	p.reportError(nil)
	p.reportError(filter.ErrEventFilteredOut)
	if len(got) != 1 {
		t.Fatalf("handler got %d events, want only the real error", len(got))
	}
}

//go:build windows

package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
)

// faultHandler fails every event; it stands in for a handler that hits a
// runtime fault while the probe is running.
type faultHandler struct{}

func (faultHandler) ID() probehandlers.ID { return probehandlers.ID(201) }
func (faultHandler) HandleEvent(*event.Event) error {
	return errors.New("synthetic runtime fault")
}

// TestRuntimeCaptureErrorReachesOnError proves the health signal end to end:
// a runtime error in the RUNNING probe (here raised by a handler) travels the
// probe's error path and arrives at the facade's OnError, not only in the log.
func TestRuntimeCaptureErrorReachesOnError(t *testing.T) {
	cfg := Config{
		EnableThreadEvents: true,
		EnableFileIOEvents: true,
		BufferSize:         64,
		MinBuffers:         1,
		MaxBuffers:         2,
		FlushTimer:         time.Second,
		StackEnrichment:    false,
	}
	errCh := make(chan error, 4)
	a, err := New(cfg, Handlers{OnError: func(e error) { errCh <- e }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a.probe.AddEventHandler(faultHandler{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	if err := a.WaitReady(ctx); err != nil {
		t.Skipf("probe did not start in this environment: %v", err)
	}
	defer a.Close()

	// A real event through the running probe hits the registered fault.
	a.probe.Handle(&event.Event{Type: event.Connect})

	select {
	case got := <-errCh:
		if got == nil || !strings.Contains(got.Error(), "synthetic runtime fault") {
			t.Fatalf("OnError got %v, want the runtime fault", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runtime error did not reach OnError")
	}
}

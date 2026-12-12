//go:build windows

package rules

import (
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/stretchr/testify/require"
)

// lanbleed/sec-tool#1331: sequenceState.lastMatch is read and written by
// evalSequence outside the state locks, while the max-span deadline timer
// (a time.AfterFunc goroutine) resets it through clear(). The tests use the
// Windows event types (the Linux test build of this package is stale) and
// run as a cross-compiled -race test binary on a Windows host.

func newLastMatchSequence(t *testing.T, maxSpan string) *sequenceState {
	t.Helper()
	c := &config.FilterConfig{Name: "lastMatch sequence"}
	f := filter.New(`
	sequence
	maxspan `+maxSpan+`
	|evt.name = 'CreateProcess'|
	|evt.name = 'CreateFile'|
	`, &config.Config{EventSource: config.EventSourceConfig{EnableFileIOEvents: true}, Filters: &config.Filters{}})
	require.NoError(t, f.Compile())
	return newSequenceState(f, c, new(ps.SnapshotterMock))
}

func lastMatchEvent(typ event.Type, ts time.Time) *event.Event {
	return &event.Event{
		Type:      typ,
		Tid:       2484,
		PID:       859,
		Timestamp: ts,
		Metadata:  make(map[event.MetadataKey]any),
	}
}

func evalLastMatch(ss *sequenceState, e *event.Event) bool {
	v := filter.AcquireValuerCache()
	defer v.Release()
	return ss.evalSequence(e, v)
}

// The monotonicity rule survives the change of representation: a later
// stage older than the last match is ignored, a newer one completes.
func TestSequenceLastMatchMonotonic(t *testing.T) {
	ss := newLastMatchSequence(t, "1h")
	t0 := time.Now()
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.CreateProcess, t0)))
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.CreateFile, t0.Add(-time.Second))), "older event must not complete the sequence")
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.CreateFile, t0)), "equal timestamp must not complete the sequence")
	require.True(t, evalLastMatch(ss, lastMatchEvent(event.CreateFile, t0.Add(time.Second))))
	ss.clearLocked()
	// after a reset there is no bound any more: a sequence older than the
	// previous match completes again
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.CreateProcess, t0.Add(-time.Hour))))
	require.True(t, evalLastMatch(ss, lastMatchEvent(event.CreateFile, t0.Add(-time.Hour+time.Second))))
}

// Under -race: the event goroutine keeps matching the first stage while the
// 1 ms max-span timer (time.AfterFunc, its own goroutine) resets the state
// through clear(). This is the production interleaving: clearLocked after a
// match runs on the event goroutine itself (engine.go), so the test does not
// call it concurrently. Before the fix the race detector reports lastMatch
// (evalSequence read/write vs clear()) and fails the test.
func TestSequenceLastMatchNoRaceWithDeadline(t *testing.T) {
	ss := newLastMatchSequence(t, "1ms")
	ts := time.Now()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for n := 0; time.Now().Before(deadline); n++ {
		ts = ts.Add(time.Microsecond)
		evalLastMatch(ss, lastMatchEvent(event.CreateProcess, ts))
		if n%64 == 0 {
			// let the deadline timer win now and then
			time.Sleep(200 * time.Microsecond)
		}
	}
}

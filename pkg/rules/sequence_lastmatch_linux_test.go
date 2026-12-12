//go:build linux

package rules

import (
	"sync"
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
// Linux event names so they run in the Linux race gate; the code under test
// is platform-neutral.

func newLastMatchSequence(t *testing.T, maxSpan string) *sequenceState {
	t.Helper()
	c := &config.FilterConfig{Name: "lastMatch sequence"}
	f := filter.New(`
	sequence
	maxspan `+maxSpan+`
	|evt.name = 'execve'|
	|evt.name = 'kill'|
	`, &config.Config{Filters: &config.Filters{}})
	require.NoError(t, f.Compile())
	return newSequenceState(f, c, ps.NewSnapshotter())
}

func lastMatchEvent(typ event.Type, name string, ts time.Time) *event.Event {
	return &event.Event{
		Type:      typ,
		Name:      name,
		Category:  event.Process,
		PID:       4242,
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
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.Execve, "execve", t0)))
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.Kill, "kill", t0.Add(-time.Second))), "older event must not complete the sequence")
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.Kill, "kill", t0)), "equal timestamp must not complete the sequence")
	require.True(t, evalLastMatch(ss, lastMatchEvent(event.Kill, "kill", t0.Add(time.Second))))
	ss.clearLocked()
	// after a reset there is no bound any more: a sequence older than the
	// previous match completes again
	require.False(t, evalLastMatch(ss, lastMatchEvent(event.Execve, "execve", t0.Add(-time.Hour))))
	require.True(t, evalLastMatch(ss, lastMatchEvent(event.Kill, "kill", t0.Add(-time.Hour+time.Second))))
}

// Under -race: evalSequence keeps matching the first stage while the 1 ms
// max-span timer and concurrent resets clear the state. Before the fix the
// race detector reports lastMatch (sequence.go read/write in evalSequence vs
// clear()) and fails the test.
func TestSequenceLastMatchNoRaceWithDeadline(t *testing.T) {
	ss := newLastMatchSequence(t, "1ms")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	// Pending writers get the lock right after a reader's RUnlock, i.e.
	// inside the window where evalSequence touches lastMatch unlocked.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					ss.clearLocked()
				}
			}
		}()
	}
	ts := time.Now()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ts = ts.Add(time.Microsecond)
		evalLastMatch(ss, lastMatchEvent(event.Execve, "execve", ts))
	}
	close(stop)
	wg.Wait()
}

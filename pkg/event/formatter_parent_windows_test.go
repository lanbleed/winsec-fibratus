//go:build windows

package event

import (
	"strings"
	"sync"
	"testing"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// Parent tags read the parent once (review #4): without a parent they
// render N/A, and the snapshotter clearing Parent concurrently
// (snapshotter Remove) must not lead to a nil dereference between the check
// and the use.
func TestColourTagParentNilAndConcurrentRemoval(t *testing.T) {
	f := &ColorFormatter{enabled: true}
	parent := &pstypes.PS{PID: 2, Name: "parent.exe", Exe: `C:\p\parent.exe`, Cmdline: "parent.exe -x"}
	ps := &pstypes.PS{PID: 3, Name: "child.exe", Ppid: 2}
	e := &Event{PS: ps}

	for _, tag := range []string{pexe, pcmd, pproc} {
		if got := f.colourTag(tag, e); !strings.Contains(got, "N/A") {
			t.Fatalf("%s without parent = %q, want N/A", tag, got)
		}
	}
	ps.Lock()
	ps.Parent = parent
	ps.Unlock()
	if got := f.colourTag(pproc, e); !strings.Contains(got, "parent.exe") {
		t.Fatalf("pproc with parent = %q", got)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ps.Lock()
			if i%2 == 0 {
				ps.Parent = nil
			} else {
				ps.Parent = parent
			}
			ps.Unlock()
		}
	}()
	for i := 0; i < 200000; i++ {
		for _, tag := range []string{pexe, pcmd, pproc} {
			_ = f.colourTag(tag, e)
		}
	}
	close(stop)
	wg.Wait()
}

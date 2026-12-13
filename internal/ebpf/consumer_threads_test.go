//go:build linux

package ebpf

import (
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// sec-tool#1339: an execve with the same StartBootTime rebuilds the PS and
// takes over the thread state. The new instance must get its own copy of the
// map: the old instance stays alive (evt.PS of in-flight events) and writes
// its map under its own mutex, the new one under another — a shared map has
// no common lock. Under -race the concurrent writers below report a DATA RACE
// when the map is shared.
func TestBuildPSCopiesThreadsOfSameProcess(t *testing.T) {
	snap := ps.NewSnapshotter()
	existing := &pstypes.PS{
		PID:           4242,
		StartBootTime: 123456789,
		Exe:           "/bin/bash",
		Threads:       map[uint32]pstypes.Thread{4242: {Tid: 4242, Pid: 4242}},
	}
	snap.Put(existing)

	next := buildPS(sampleExecve().toEvent(), snap)
	if next == existing {
		t.Fatal("buildPS returned the existing instance")
	}
	if _, ok := next.Threads[4242]; !ok {
		t.Fatal("thread state was not taken over")
	}
	next.AddThread(pstypes.Thread{Tid: 1, Pid: 4242})
	existing.RLock()
	_, leaked := existing.Threads[1]
	existing.RUnlock()
	if leaked {
		t.Fatal("new instance writes into the existing instance's thread map")
	}

	var wg sync.WaitGroup
	for _, p := range []*pstypes.PS{existing, next} {
		wg.Add(1)
		go func(p *pstypes.PS) {
			defer wg.Done()
			for i := uint32(100); i < 2100; i++ {
				p.AddThread(pstypes.Thread{Tid: i, Pid: 4242})
				p.RemoveThread(i)
			}
		}(p)
	}
	wg.Wait()
}

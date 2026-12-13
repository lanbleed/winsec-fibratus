package types

import (
	"sync"
	"testing"
)

// The snapshotter rewrites Parent and Exe of an already published process
// under ps.Lock (enrichment, image load). GetParent/GetExe and Walk must read
// them under the read lock; run with -race (review #4, sec-tool#1331 thread).
func TestLockedReadsParentExeAndWalk(t *testing.T) {
	grand := &PS{PID: 1, Name: "grand"}
	parentA := &PS{PID: 2, Name: "a", Parent: grand}
	parentB := &PS{PID: 3, Name: "b", Parent: grand}
	child := &PS{PID: 4, Name: "child", Exe: "x", Parent: parentA}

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
			child.Lock()
			if i%2 == 0 {
				child.Parent, child.Exe = parentB, "/long/path/x"
			} else {
				child.Parent, child.Exe = parentA, "x"
			}
			child.Unlock()
		}
	}()
	for i := 0; i < 20000; i++ {
		if p := child.GetParent(); p != parentA && p != parentB {
			t.Fatalf("unexpected parent %v", p)
		}
		if exe := child.GetExe(); exe != "x" && exe != "/long/path/x" {
			t.Fatalf("unexpected exe %q", exe)
		}
		n := 0
		Walk(func(*PS) { n++ }, child)
		if n != 2 {
			t.Fatalf("walk visited %d ancestors, want 2", n)
		}
	}
	close(stop)
	wg.Wait()
}

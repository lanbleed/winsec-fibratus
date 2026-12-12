//go:build windows

package types

import (
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/util/va"
)

// GetModules must hand out a copy: RemoveModule compacts the live slice in
// place, so a returned live slice would change under the filter that holds it.
func TestGetModulesReturnsCopy(t *testing.T) {
	ps := &PS{PID: 7, Threads: map[uint32]Thread{}}
	ps.AddModule(Module{Name: "a.dll", BaseAddress: va.Address(0x1000), Size: 1})
	ps.AddModule(Module{Name: "b.dll", BaseAddress: va.Address(0x2000), Size: 1})

	mods := ps.GetModules()
	ps.RemoveModule(va.Address(0x1000))

	if len(mods) != 2 || mods[0].Name != "a.dll" || mods[1].Name != "b.dll" {
		t.Fatalf("GetModules result changed after RemoveModule: %+v", mods)
	}
	if got := ps.GetModules(); len(got) != 1 || got[0].Name != "b.dll" {
		t.Fatalf("live modules = %+v, want [b.dll]", got)
	}

	ps.AddThread(Thread{Tid: 1})
	threads := ps.GetThreads()
	ps.RemoveThread(1)
	if _, ok := threads[1]; !ok {
		t.Fatal("GetThreads result changed after RemoveThread")
	}
}

// Token attributes and modules are written under ps.Lock by the snapshotter
// and AddModule/RemoveModule; the getters read under RLock. Run with -race.
func TestLockedReadsTokenAndModules(t *testing.T) {
	ps := &PS{PID: 8, Threads: map[uint32]Thread{}}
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
			ps.TokenElevationType, ps.IsTokenElevated, ps.TokenIntegrityLevel = "Full", i%2 == 0, "High"
			ps.Unlock()
			base := va.Address(0x1000 + uint64(i%8)*0x1000)
			ps.AddModule(Module{Name: "m.dll", BaseAddress: base, Size: 1})
			ps.RemoveModule(base)
		}
	}()
	for i := 0; i < 20000; i++ {
		_, _ = ps.GetTokenElevation()
		_ = ps.GetTokenIntegrityLevel()
		for _, m := range ps.GetModules() {
			_ = m.Name
		}
		_ = ps.String()
	}
	close(stop)
	wg.Wait()
}

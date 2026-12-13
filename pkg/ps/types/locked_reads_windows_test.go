//go:build windows

package types

import (
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/pe"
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

// SetPEIfNil: the first stored PE wins, later lazy parses get it back, and
// concurrent publishers all observe the same pointer (review #4).
func TestSetPEIfNilFirstWriterWins(t *testing.T) {
	ps := &PS{PID: 9}
	first, second := &pe.PE{NumberOfSections: 1}, &pe.PE{NumberOfSections: 2}
	if got := ps.SetPEIfNil(first); got != first {
		t.Fatalf("first SetPEIfNil returned %p, want %p", got, first)
	}
	if got := ps.SetPEIfNil(second); got != first {
		t.Fatalf("second SetPEIfNil returned %p, want the first PE %p", got, first)
	}
	if got := ps.GetPE(); got != first {
		t.Fatalf("GetPE = %p, want %p", got, first)
	}

	ps2 := &PS{PID: 10}
	const n = 16
	got := make([]*pe.PE, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i] = ps2.SetPEIfNil(&pe.PE{NumberOfSections: uint16(i)})
			_ = ps2.GetPE()
		}(i)
	}
	wg.Wait()
	for i := 1; i < n; i++ {
		if got[i] != got[0] {
			t.Fatalf("publisher %d saw %p, publisher 0 saw %p", i, got[i], got[0])
		}
	}
}

// FindModule/FindModuleByAddr/FindModuleByVa return copies: a caller that
// holds the result must not see (or cause) changes of the live slice, and
// AddModule must not add the same base address twice under concurrency.
func TestFindModuleReturnsCopyAndAddModuleOnce(t *testing.T) {
	ps := &PS{PID: 11, Threads: map[uint32]Thread{}}
	ps.AddModule(Module{Name: `C:\x\a.dll`, BaseAddress: va.Address(0x1000), Size: 0x100})

	for name, m := range map[string]*Module{
		"FindModule":       ps.FindModule(`a.dll`),
		"FindModuleByAddr": ps.FindModuleByAddr(va.Address(0x1000)),
		"FindModuleByVa":   ps.FindModuleByVa(va.Address(0x1010)),
	} {
		if m == nil {
			t.Fatalf("%s: module not found", name)
		}
		m.Name = "changed-by-caller"
		if live := ps.GetModules(); live[0].Name != `C:\x\a.dll` {
			t.Fatalf("%s returned a pointer into the live slice: %q", name, live[0].Name)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ps.AddModule(Module{Name: `C:\x\b.dll`, BaseAddress: va.Address(0x2000), Size: 0x100})
		}()
	}
	wg.Wait()
	if n := len(ps.GetModules()); n != 2 {
		t.Fatalf("modules = %d, want 2 (a.dll + one b.dll)", n)
	}
}

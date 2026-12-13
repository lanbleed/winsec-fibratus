//go:build windows

package pe

import (
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/sys"
)

// The filter accessor fills in signature and modification state lazily on
// a PE that is already shared through PS.PE; readers on other goroutines go
// through the locked methods (review #4). Run with -race.
func TestPELazyStateIsLocked(t *testing.T) {
	p := &PE{}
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
			p.VerifySignature(func() (bool, bool, *sys.Cert) { return true, i%2 == 0, &sys.Cert{Subject: "s"} })
			p.SetModified(i%2 == 0)
		}
	}()
	for i := 0; i < 20000; i++ {
		_ = p.IsSignatureVerified()
		_, _ = p.IsSigned(), p.IsTrusted()
		_ = p.Modified()
		if c := p.Certificate(); c != nil {
			_ = c.Subject
		}
	}
	close(stop)
	wg.Wait()
	if !p.IsSignatureVerified() || !p.IsSigned() {
		t.Fatal("signature state lost")
	}
}

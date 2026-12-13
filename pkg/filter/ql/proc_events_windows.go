//go:build windows

package ql

import "github.com/rabbitstack/fibratus/pkg/event"

// createProcessVariants returns the internal kernel-provider variant that a
// sequence expression keyed on CreateProcess must also accept. The internal
// type only exists on Windows, so the constant is isolated here.
func createProcessVariants(t event.Type) []event.Type {
	if t == event.CreateProcess {
		return []event.Type{event.CreateProcessInternal}
	}
	return nil
}

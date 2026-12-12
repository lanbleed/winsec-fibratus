//go:build !windows

package ql

import "github.com/rabbitstack/fibratus/pkg/event"

// createProcessVariants is a no-op on non-Windows platforms where the internal
// kernel-provider event types do not exist.
func createProcessVariants(event.Type) []event.Type { return nil }

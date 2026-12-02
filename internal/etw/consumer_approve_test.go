//go:build windows

package etw

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/rabbitstack/fibratus/internal/etw/approvers"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"golang.org/x/sys/windows"
)

// fileRecord builds a minimal FileIo record with the given opcode. The buffer
// is kept alive for the duration of the test.
func fileRecord(t *testing.T, opcode uint8, buf []byte) *etw.EventRecord {
	t.Helper()
	b := append([]byte(nil), buf...)
	r := &etw.EventRecord{}
	r.Header.ProviderID = event.FileEventGUID
	r.Header.EventDescriptor.Opcode = opcode
	r.BufferLen = uint16(len(b))
	r.Buffer = uintptr(unsafe.Pointer(&b[0]))
	t.Cleanup(func() { _ = b })
	return r
}

// createFileBuf is a CreateFile payload: Irp, FileObject, ThreadId, Options,
// Attributes, ShareAccess and an empty, null-terminated OpenPath.
func createFileBuf(irp uint64) []byte {
	b := make([]byte, 34)
	binary.LittleEndian.PutUint64(b[0:], irp)
	return b
}

// fileOpEndBuf is a FileOpEnd payload: Irp, ExtraInformation (disposition)
// and Status.
func fileOpEndBuf(irp, disposition uint64) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint64(b[0:], irp)
	binary.LittleEndian.PutUint64(b[8:], disposition)
	return b
}

// TestApproveTypesReleasedCreateFileAsCreateFile is the regression guard for
// lanbleed/sec-tool#1176: the file system approver releases the held-back
// CreateFile record on the matching FileOpEnd. The consumer must type that
// record as CreateFile; typing it as the state-only FileOpEnd drops every
// CreateFile before listeners and rules see it.
func TestApproveTypesReleasedCreateFileAsCreateFile(t *testing.T) {
	c := &Consumer{approvers: approvers.New(nil, nil)}
	const irp = 0xffffd78d965e07c8

	create := fileRecord(t, event.CreateFileID, createFileBuf(irp))
	if typ := event.NewTypeFromEventRecord(create); typ != event.CreateFile {
		t.Fatalf("CreateFile record typed as %v", typ)
	}
	if _, _, ok := c.approve(create, event.CreateFile); ok {
		t.Fatal("CreateFile must be held back until its FileOpEnd arrives")
	}

	end := fileRecord(t, event.FileOpEndID, fileOpEndBuf(irp, windows.FILE_CREATE))
	endType := event.NewTypeFromEventRecord(end)
	if endType != event.FileOpEnd {
		t.Fatalf("FileOpEnd record typed as %v", endType)
	}
	rec, typ, ok := c.approve(end, endType)
	if !ok {
		t.Fatal("FileOpEnd with a create disposition must release the CreateFile")
	}
	defer c.approvers.Cleanup(rec)
	if rec == end {
		t.Fatal("approver must release the held CreateFile record, not the FileOpEnd")
	}
	if typ != event.CreateFile {
		t.Fatalf("released record typed as %v, want CreateFile", typ)
	}
	if typ.OnlyState() {
		t.Fatal("released CreateFile must not be a state-only type")
	}
}

// TestApproveKeepsTypeOfPassThroughRecord checks that a record the approvers
// pass through unchanged keeps the type computed from it.
func TestApproveKeepsTypeOfPassThroughRecord(t *testing.T) {
	c := &Consumer{approvers: approvers.New(nil, nil)}
	r := &etw.EventRecord{} // not a FileIo/StackWalk record
	rec, typ, ok := c.approve(r, event.CreateProcess)
	if !ok || rec != r || typ != event.CreateProcess {
		t.Fatalf("pass-through changed: ok=%v same=%v type=%v", ok, rec == r, typ)
	}
}

// TestApproveRejectsUnmatchedFileOpEnd checks that a FileOpEnd without a held
// CreateFile is not promoted.
func TestApproveRejectsUnmatchedFileOpEnd(t *testing.T) {
	c := &Consumer{approvers: approvers.New(nil, nil)}
	end := fileRecord(t, event.FileOpEndID, fileOpEndBuf(42, windows.FILE_CREATE))
	if _, _, ok := c.approve(end, event.FileOpEnd); ok {
		t.Fatal("unmatched FileOpEnd must not be approved")
	}
}

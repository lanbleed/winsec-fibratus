//go:build windows

package mail

import (
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// The template reads the parent once ({{ with .PS.GetParent }}): with and
// without a parent it renders, and without one it falls back to N/A + Ppid.
func TestRenderHTMLTemplateParentOnce(t *testing.T) {
	render := func(parent *pstypes.PS) string {
		t.Helper()
		out, err := renderHTMLTemplate(alertsender.Alert{
			Title:    "t",
			Severity: alertsender.Normal,
			Events: []*event.Event{{
				Type:      event.CreateFile,
				Timestamp: time.Now(),
				Params: event.Params{
					params.FileObject:    {Name: params.FileObject, Type: params.Uint64, Value: uint64(1)},
					params.FilePath:      {Name: params.FilePath, Type: params.UnicodeString, Value: `C:\x\file.txt`},
					params.FileType:      {Name: params.FileType, Type: params.AnsiString, Value: "file"},
					params.FileOperation: {Name: params.FileOperation, Type: params.Enum, Value: uint32(1)},
				},
				Metadata: map[event.MetadataKey]any{},
				PS:       &pstypes.PS{PID: 10, Ppid: 77, Name: "child.exe", Exe: `C:\c\child.exe`, Parent: parent},
			}},
		})
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return out
	}
	if out := render(nil); !strings.Contains(out, "N/A 77") {
		t.Fatal("no parent: want N/A with Ppid 77")
	}
	if out := render(&pstypes.PS{PID: 2034, Name: "parent.exe"}); !strings.Contains(out, "parent.exe (2034)") {
		t.Fatal("parent: want parent.exe (2034)")
	}
}

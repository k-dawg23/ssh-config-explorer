package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/software"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestFoundationWindow(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	window := NewWindow(app)
	if window.Title() != Title {
		t.Fatalf("window title = %q", window.Title())
	}
	chrome := window.Content().(*fyne.Container)
	body := chrome.Objects[0].(*fyne.Container)
	content := body.Objects[0].(*fyne.Container)
	if status := content.Objects[0].(*fyne.Container).Objects[0].(*widget.Label).Text; status != "No configuration open" {
		t.Fatalf("initial status = %q", status)
	}
	window.Close()
}

func TestPathEntry(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	window := app.NewWindow("Path entry test")
	defer window.Close()

	calls := 0
	var actual string
	onSelect := func(value string) {
		actual = value
		calls++
	}
	// No fixture is created. Selection of a nonexistent path proves selection
	// does not depend on a successful open or even on a stat.
	path := filepath.Join(t.TempDir(), "space dir", "config")
	entry, _ := showPathEntry(window, onSelect)
	entry.SetText(path)
	entry.OnSubmitted(entry.Text)
	if calls != 1 || actual != path {
		t.Fatalf("extensionless selection = %q, calls = %d", actual, calls)
	}

	entry, cancel := showPathEntry(window, onSelect)
	entry.SetText(path + "-cancelled")
	test.Tap(cancel)
	if calls != 1 || entry.Text != "" {
		t.Fatal("cancellation published or retained a path")
	}

	entry, cancel = showPathEntry(window, onSelect)
	defer test.Tap(cancel)
	entry.SetText("relative")
	entry.OnSubmitted(entry.Text)
	if calls != 1 {
		t.Fatal("an invalid path reached the selection callback")
	}
}

// Opt in to measurements because heap sizes and rendering times are host dependent.
func TestThemeRetention(t *testing.T) {
	if os.Getenv("SSH_EXPLORER_THEME_PROBE") != "1" {
		t.Skip("set SSH_EXPLORER_THEME_PROBE=1 to measure retained heap")
	}
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Settings().SetTheme(explorerTheme{})
	surface := software.NewCanvas()
	surface.Resize(fyne.NewSize(760, 440))

	for _, scoped := range []bool{false, true} {
		label := "app theme"
		if scoped {
			label = "per-view ThemeOverride"
		}
		for i := 0; i <= 180; i++ {
			if i > 0 {
				items := make([]fyne.CanvasObject, 16)
				for line := range items {
					text := fmt.Sprintf("Host synthetic-%03d-%02d.example  %s", i, line, strings.Repeat("sample ", 4))
					items[line] = widget.NewLabelWithStyle(text, fyne.TextAlignLeading, fyne.TextStyle{Bold: line%2 == 0})
				}
				var view fyne.CanvasObject = container.NewVBox(items...)
				if scoped {
					view = container.NewThemeOverride(view, explorerTheme{})
				}
				surface.SetContent(view)
				_ = surface.Capture()
				surface.SetContent(widget.NewLabel(""))
			}
			if i%30 == 0 {
				runtime.GC()
				runtime.GC()
				var heap runtime.MemStats
				runtime.ReadMemStats(&heap)
				t.Logf("%s iteration=%d heap_bytes=%d heap_objects=%d", label, i, heap.HeapAlloc, heap.HeapObjects)
			}
		}
		// Capture again after expiry so cache eviction can run before measurement.
		wait := 65 * time.Second
		if ttl, err := time.ParseDuration(os.Getenv("FYNE_CACHE")); err == nil && ttl > 0 {
			wait = max(ttl, 10*time.Second) + time.Second
		}
		time.Sleep(wait)
		_ = surface.Capture()
		runtime.GC()
		runtime.GC()
		var settled runtime.MemStats
		runtime.ReadMemStats(&settled)
		t.Logf("%s settled=%s heap_bytes=%d heap_objects=%d", label, wait, settled.HeapAlloc, settled.HeapObjects)
	}
}

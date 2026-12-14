package ui

import (
	_ "embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/k-dawg23/ssh-config-explorer/internal/guarded"
)

const (
	Title   = "SSH Config Explorer"
	Version = "0.1.0-foundation"
)

//go:embed branding.png
var branding []byte

func NewWindow(app fyne.App) fyne.Window {
	app.Settings().SetTheme(explorerTheme{})
	window := app.NewWindow(Title)
	logo := canvas.NewImageFromResource(fyne.NewStaticResource("branding.png", branding))
	logo.FillMode = canvas.ImageFillContain
	logo.SetMinSize(fyne.NewSize(48, 48))
	title := widget.NewLabelWithStyle(Title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	title.SizeName = "appTitle"
	about := widget.NewButton("About", func() {
		showAbout(window)
	})
	header := container.NewBorder(nil, nil, logo, container.NewCenter(about), title)
	band := container.NewStack(canvas.NewRectangle(color.NRGBA{16, 27, 53, 255}), container.NewPadded(header))
	status := widget.NewLabelWithStyle("No configuration open", fyne.TextAlignCenter, fyne.TextStyle{})
	status.Wrapping = fyne.TextWrapWord
	choose := widget.NewButton("Enter file path…", func() {
		showPathEntry(window, func(_ string) {
			status.SetText("Path selected. File loading is unavailable in this build.")
		})
	})
	choose.Importance = widget.HighImportance
	body := container.NewCenter(container.NewVBox(container.NewGridWrap(fyne.NewSize(460, 34), status), container.NewCenter(container.NewThemeOverride(choose, primaryTheme{}))))
	window.SetContent(container.NewBorder(band, nil, nil, nil, body))
	window.Resize(fyne.NewSize(800, 600))
	return window
}

func showAbout(window fyne.Window) {
	content := container.NewVBox(
		widget.NewLabelWithStyle(Title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel(Version),
		widget.NewLabel("One Week Builds"),
	)
	about := widget.NewModalPopUp(container.NewPadded(content), window.Canvas())
	content.Add(widget.NewButton("Close", about.Hide))
	about.Show()
}

// showPathEntry passes a validated path string to the caller without accessing the filesystem.
func showPathEntry(window fyne.Window, selected func(string)) (*widget.Entry, *widget.Button) {
	path := widget.NewEntry()
	path.SetPlaceHolder("Absolute path to the configuration file")
	errorText := widget.NewLabel("")
	message := container.NewVBox(
		widget.NewLabel("Configuration file path"),
		container.NewGridWrap(fyne.NewSize(480, 40), path),
		errorText,
	)
	choose := widget.NewModalPopUp(container.NewPadded(message), window.Canvas())
	closePicker := func() {
		path.SetText("")
		choose.Hide()
	}
	save := widget.NewButton("Select", func() {
		if !guarded.ValidPath(path.Text) {
			errorText.SetText("Enter a permitted absolute path.")
			return
		}
		value := path.Text
		closePicker()
		selected(value)
	})
	cancel := widget.NewButton("Cancel", closePicker)
	message.Add(container.NewHBox(cancel, save))
	path.OnSubmitted = func(string) { save.OnTapped() }
	choose.Show()
	window.Canvas().Focus(path)
	return path, cancel
}

package main

import (
	"fyne.io/fyne/v2/app"

	"github.com/k-dawg23/ssh-config-explorer/internal/ui"
)

func main() {
	application := app.NewWithID("uk.kdawg.ssh-config-explorer")
	ui.NewWindow(application).ShowAndRun()
}

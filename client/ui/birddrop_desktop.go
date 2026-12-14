//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"

	"github.com/wailsapp/wails/v3/pkg/application"
)

type birdDropDesktop struct {
	app *application.App
}

func newBirdDropDesktop(app *application.App) *birdDropDesktop {
	return &birdDropDesktop{app: app}
}

func (d *birdDropDesktop) ChoosePath(ctx context.Context, title string, folder bool) (string, error) {
	dialog := d.app.Dialog.OpenFile()
	if w, ok := ctx.Value(application.WindowKey).(application.Window); ok && w != nil {
		dialog.AttachToWindow(w)
	}
	return dialog.
		SetTitle(title).
		CanChooseFiles(!folder).
		CanChooseDirectories(folder).
		CanCreateDirectories(folder).
		ResolvesAliases(true).
		PromptForSingleSelection()
}

func (d *birdDropDesktop) ClipboardText() (string, bool) {
	return d.app.Clipboard.Text()
}

func (d *birdDropDesktop) SetClipboardText(text string) bool {
	return d.app.Clipboard.SetText(text)
}

package main

import (
	"context"
	"embed"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"zakopw/internal/desk"
)

//go:embed all:ui
var assets embed.FS

func main() {
	root, e := desk.Root()
	if e != nil {
		panic(e)
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		panic(e)
	}
	if e = wails.Run(windowOptions(root)); e != nil {
		panic(e)
	}
}

func windowOptions(root string) *options.App {
	web, e := fs.Sub(assets, "ui/dist")
	if e != nil {
		panic(e)
	}
	app := &App{root: root}
	return &options.App{
		Title: "zakopW", Width: 1120, Height: 744, MinWidth: 940, MinHeight: 650, Frameless: true,
		BackgroundColour:   options.NewRGB(244, 247, 252),
		AssetServer:        &assetserver.Options{Assets: web},
		OnStartup:          func(ctx context.Context) { app.ctx = ctx },
		Windows:            &windows.Options{WebviewUserDataPath: filepath.Join(root, "WebView"), DisablePinchZoom: true},
		Bind:               []interface{}{app},
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "cd549f91-213d-4876-bcc9-3c2a7ed66cfa", OnSecondInstanceLaunch: func(options.SecondInstanceData) { runtime.WindowUnminimise(app.ctx); runtime.WindowShow(app.ctx) }},
	}
}

func (a *App) Browse() (string, error) {
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Выберите приложение", Filters: []runtime.FileFilter{{DisplayName: "Программы Windows", Pattern: "*.exe"}}})
}

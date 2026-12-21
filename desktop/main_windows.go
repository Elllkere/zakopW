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
	"zakopw/internal/layout"
)

//go:embed all:ui
var assets embed.FS

func main() {
	if layout.XrayDesktop && !layout.Pilot && layout.DesktopCore() == "" {
		return
	}
	if setupCommand(os.Args[1:]) {
		return
	}
	root, e := desk.Root()
	if e != nil {
		panic(e)
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		panic(e)
	}
	opts := windowOptions(root)
	if layout.Portable && len(os.Args) == 2 && os.Args[1] == "--after-update" && !finishDesktopUpdate(opts.Bind[0].(*App)) {
		return
	}
	resident(opts, len(os.Args) == 2 && os.Args[1] == "--tray")
	if e = wails.Run(opts); e != nil {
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

func (a *App) Browse(language string) (string, error) {
	title, programs := "Выберите приложение", "Программы Windows"
	if language == "en" {
		title, programs = "Choose an application", "Windows applications"
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: title, Filters: []runtime.FileFilter{{DisplayName: programs, Pattern: "*.exe"}}})
}

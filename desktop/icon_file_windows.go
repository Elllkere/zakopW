package main

import (
	"errors"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

var errSVG = errors.New("invalid SVG file")

const svgTitle = "zakopW · SVG"

func (a *App) ChooseSiteIcon() (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: svgTitle, Filters: []runtime.FileFilter{{DisplayName: "SVG", Pattern: "*.svg"}}})
	if err != nil {
		return "", errSVG
	}
	if path == "" {
		return "", nil
	}
	return readSiteIcon(path)
}

func readSiteIcon(path string) (string, error) {
	if !strings.EqualFold(filepath.Ext(path), ".svg") {
		return "", errSVG
	}
	f, e := os.Open(path)
	if e != nil {
		return "", errSVG
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
		return "", errSVG
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 || !utf8.Valid(b) {
		return "", errSVG
	}
	raw := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if raw == "" {
		return "", errSVG
	}
	return raw, nil
}

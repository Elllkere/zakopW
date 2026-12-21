package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"zakopw/internal/desk"
	"zakopw/internal/layout"
)

// build.ps1 supplies the same version to the PE manifest, Go and WiX.
var appVersion = "1.0.0"

const githubRepo = "Elllkere/zakopW"
const latestURL = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
const portableAsset = "zakopW-Portable-x64.zip"
const portableName = "zakopW-Desktop.exe"
const maxPackage = 128 << 20

var errPackage = errors.New("invalid update package")

type ReleaseInfo struct {
	Version string
	Status  string
}

type releaseAsset struct {
	Name, State, Digest string
	URL                 string `json:"browser_download_url"`
	Size                int64
}
type githubRelease struct {
	Tag               string `json:"tag_name"`
	Draft, Prerelease bool
	Assets            []releaseAsset
}

func versionNumber(v string) (uint32, bool) {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return 0, false
	}
	var n uint32
	for i, s := range parts {
		bits := 8
		if i == 2 {
			bits = 16
		}
		u, e := strconv.ParseUint(s, 10, bits)
		if e != nil || strconv.FormatUint(u, 10) != s {
			return 0, false
		}
		n = n<<bits | uint32(u)
	}
	return n, true
}

func (r githubRelease) selectAsset(current string) (ReleaseInfo, releaseAsset) {
	bad := ReleaseInfo{Status: "invalid"}
	installed, valid := versionNumber(current)
	next, ok := versionNumber(r.Tag)
	if !ok || !valid || r.Draft || r.Prerelease {
		return bad, releaseAsset{}
	}
	if next <= installed {
		return ReleaseInfo{Status: "current", Version: current}, releaseAsset{}
	}
	var asset releaseAsset
	for _, a := range r.Assets {
		if a.Name != portableAsset {
			continue
		}
		if asset.Name != "" {
			return bad, releaseAsset{}
		}
		asset = a
	}
	expected := "https://github.com/" + githubRepo + "/releases/download/" + r.Tag + "/" + portableAsset
	hash, e := hex.DecodeString(strings.TrimPrefix(asset.Digest, "sha256:"))
	if asset.State != "uploaded" || asset.URL != expected || asset.Size < 1 || asset.Size > maxPackage || !strings.HasPrefix(asset.Digest, "sha256:") || e != nil || len(hash) != sha256.Size {
		return bad, releaseAsset{}
	}
	return ReleaseInfo{Status: "available", Version: strings.TrimPrefix(r.Tag, "v")}, asset
}
func releaseRedirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	if len(via) > 4 || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return http.ErrUseLastResponse
	}
	switch u.Hostname() {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	}
	return http.ErrUseLastResponse
}

func releaseGet(ctx context.Context, client *http.Client, addr string) (*http.Response, error) {
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if e != nil {
		return nil, e
	}
	r.Header.Set("User-Agent", "zakopW/"+appVersion)
	if addr == latestURL {
		r.Header.Set("Accept", "application/vnd.github+json")
	}
	return client.Do(r)
}

func latestRelease(ctx context.Context, client *http.Client) (ReleaseInfo, releaseAsset) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	fail := ReleaseInfo{Status: "failed"}
	res, e := releaseGet(ctx, client, latestURL)
	if e != nil {
		return fail, releaseAsset{}
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotFound:
		return ReleaseInfo{Status: "empty"}, releaseAsset{}
	case http.StatusOK:
	default:
		return fail, releaseAsset{}
	}
	body, e := io.ReadAll(io.LimitReader(res.Body, 2<<20+1))
	var r githubRelease
	if e != nil || len(body) > 2<<20 || json.Unmarshal(body, &r) != nil {
		return fail, releaseAsset{}
	}
	return r.selectAsset(appVersion)
}

// Only the canonical executable is ever written. No ZIP pathname is used
// as a destination, even for an archive from the configured repository.
func extractUpdate(data []byte, asset releaseAsset, dir string) (string, error) {
	sum := sha256.Sum256(data)
	if int64(len(data)) != asset.Size || asset.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
		return "", errPackage
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) > 32 {
		return "", errPackage
	}
	var entry *zip.File
	for _, f := range z.File {
		if !strings.EqualFold(f.Name, portableName) {
			continue
		}
		if entry != nil || f.Name != portableName || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxPackage {
			return "", errPackage
		}
		entry = f
	}
	if entry == nil {
		return "", errPackage
	}
	r, e := entry.Open()
	if e != nil {
		return "", errPackage
	}
	defer r.Close()
	tmp, e := os.CreateTemp(dir, ".zakopW-update-*.exe")
	if e != nil {
		return "", e
	}
	n, e := io.Copy(tmp, io.LimitReader(r, maxPackage+1))
	if e == nil {
		e = tmp.Sync()
	}
	if closeErr := tmp.Close(); e != nil || closeErr != nil || n != int64(entry.UncompressedSize64) {
		os.Remove(tmp.Name())
		return "", errPackage
	}
	return tmp.Name(), nil
}

// Read the candidate as data without loading executable code.
func matchesDesktop(file, version string) bool {
	h, e := windows.LoadLibraryEx(file, 0, windows.LOAD_LIBRARY_AS_DATAFILE)
	if e != nil {
		return false
	}
	defer windows.FreeLibrary(h)
	r, e := windows.FindResource(h, windows.ResourceID(1), windows.ResourceID(24))
	if e != nil {
		return false
	}
	data, e := windows.LoadResourceData(h, r)
	var manifest struct {
		Identity struct {
			Name    string `xml:"name,attr"`
			Version string `xml:"version,attr"`
		} `xml:"assemblyIdentity"`
	}
	return e == nil && xml.Unmarshal(data, &manifest) == nil && manifest.Identity.Name == "zakopW.Desktop" && manifest.Identity.Version == version+".0"
}

// Require a second lookup after confirmation. The WebView supplies only
// the displayed version, never a download URL, digest, path or command.
func (a *App) InstallUpdate(version string) string {
	if desk.ControlDisabled() || !layout.Portable || !a.updating.CompareAndSwap(false, true) {
		return "failed"
	}
	defer a.updating.Store(false)
	exe, e := os.Executable()
	if e != nil || !strings.EqualFold(filepath.Base(exe), portableName) {
		return "replace"
	}
	client := &http.Client{CheckRedirect: releaseRedirect}
	info, asset := latestRelease(a.ctx, client)
	if info.Status != "available" {
		return info.Status
	}
	if info.Version != version {
		return "changed"
	}
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
	defer cancel()
	res, e := releaseGet(ctx, client, asset.URL)
	if e != nil {
		return "failed"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "failed"
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, asset.Size+1))
	if e != nil {
		return "failed"
	}
	candidate, e := extractUpdate(data, asset, filepath.Dir(exe))
	if errors.Is(e, errPackage) {
		return "invalid"
	}
	if e != nil {
		return "replace"
	}
	defer os.Remove(candidate)
	if !matchesDesktop(candidate, version) {
		return "invalid"
	}
	if !a.exiting.CompareAndSwap(false, true) {
		return "failed"
	}
	if e = a.stopForExit(); e != nil {
		a.exiting.Store(false)
		return "replace"
	}
	e = replaceDesktop(exe, candidate, func() error {
		cmd := exec.Command(exe, "--after-update")
		cmd.Dir = filepath.Dir(exe)
		return cmd.Start()
	})
	if e != nil {
		a.exiting.Store(false)
		a.mu.Lock()
		a.restoreSession()
		a.mu.Unlock()
		return "replace"
	}
	a.allowQuit.Store(true)
	runtime.Quit(a.ctx)
	return "restarting"
}

func previousExe(exe string, pid int) string { return exe + ".old-" + strconv.Itoa(pid) }

func replaceDesktop(exe, candidate string, start func() error) error {
	prev := previousExe(exe, os.Getpid())
	if _, err := os.Lstat(prev); !os.IsNotExist(err) {
		return errPackage
	}
	if err := os.Rename(exe, prev); err != nil {
		return err
	}
	err := os.Rename(candidate, exe)
	if err == nil {
		err = start()
	}
	if err != nil {
		return errors.Join(err, os.Rename(prev, exe))
	}
	return nil
}

func finishDesktopUpdate(a *App) bool {
	if desk.ControlDisabled() {
		return false
	}
	exe, e := os.Executable()
	pid := os.Getppid()
	if e != nil || pid <= 0 {
		return false
	}
	previous := previousExe(exe, pid)
	if _, e = os.Stat(previous); e != nil {
		return false
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if e == nil {
		defer windows.CloseHandle(h)
		if result, e := windows.WaitForSingleObject(h, 60000); e != nil || result != windows.WAIT_OBJECT_0 {
			return false
		}
	} else if !errors.Is(e, windows.ERROR_INVALID_PARAMETER) {
		return false
	}
	_ = os.Remove(previous)
	if a.NetworkService() == "upgrade" {
		// Only an existing compatible installation owned by this user is eligible.
		// On cancelled UAC, Settings still offers the embedded package for retry.
		if a.SetupNetwork("install") != nil {
			a.upgradePending = true
		}
	}
	return true
}

// Bump when Network requires a new package even on the same pipe.
const minimumNetwork = "0.21.0"

func serviceCompatibility(version string) string {
	v, ok := versionNumber(version)
	required, _ := versionNumber(minimumNetwork)
	if !ok {
		return "conflict"
	}
	if v < required {
		return "upgrade"
	}
	return "installed"
}

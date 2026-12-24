package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func releaseFixture(body []byte) githubRelease {
	v := "v1.100.0"
	return githubRelease{Tag: v, Assets: []releaseAsset{{Name: portableAsset, URL: "https://github.com/" + githubRepo + "/releases/download/" + v + "/" + portableAsset, Size: int64(len(body)), State: "uploaded", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(body))}}}
}

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseSchedule(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	r := releaseFixture([]byte("zip"))
	calls, code := 0, http.StatusOK
	client := &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != latestURL {
			t.Fatal("automatic check must only request release metadata")
		}
		calls++
		data, _ := json.Marshal(r)
		return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	s := new(releaseSchedule)
	check := func(after time.Duration, manual bool, wantCalls int, status, version string) {
		t.Helper()
		now = now.Add(after)
		before := calls
		info, checked := s.check(t.Context(), dir, client, now, manual)
		if calls != wantCalls || checked != (calls > before) || info.Status != status || info.Version != version {
			t.Fatalf("got %+v after %d requests, checked=%t", info, calls, checked)
		}
	}
	check(0, false, 1, "available", "1.100.0")
	s = new(releaseSchedule) // restart before the daily deadline
	check(24*time.Hour-time.Second, false, 1, "available", "1.100.0")
	code = http.StatusServiceUnavailable
	check(time.Second, false, 2, "failed", "1.100.0")
	s = new(releaseSchedule)
	check(59*time.Minute, false, 2, "failed", "1.100.0")
	code = http.StatusOK
	r.Tag = "v" + appVersion
	check(time.Minute, false, 3, "current", appVersion)
	r = releaseFixture([]byte("zip"))
	check(time.Minute, true, 4, "available", "1.100.0")
	check(23*time.Hour, false, 4, "available", "1.100.0")
	code = http.StatusNotFound
	check(48*time.Hour, false, 5, "empty", "")
	check(-time.Hour, false, 6, "empty", "")
	for _, invalid := range []releaseRecord{
		{Installed: "0.0.0", Checked: now.Unix(), Info: ReleaseInfo{Status: "empty"}},
		{Installed: appVersion, Checked: now.Unix(), Info: ReleaseInfo{Status: "available", Version: appVersion}},
		{Installed: appVersion, Checked: now.Unix(), Info: ReleaseInfo{Status: "failed", Version: "bogus"}},
	} {
		raw, _ := json.Marshal(invalid)
		if err := os.WriteFile(filepath.Join(dir, "release-check.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		s = new(releaseSchedule)
		check(0, false, calls+1, "empty", "")
	}
}

func TestReleaseLookup(t *testing.T) {
	r := releaseFixture([]byte("zip"))
	res := func(code int) ReleaseInfo {
		client := &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != latestURL || req.Method != "GET" || req.Header.Get("Authorization") != "" {
				t.Fatal("unexpected request")
			}
			data, _ := json.Marshal(r)
			return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		info, _ := latestRelease(t.Context(), client)
		return info
	}
	if res(404).Status != "empty" || res(403).Status != "failed" || res(200).Status != "available" {
		t.Fatal("unexpected release result")
	}
	for _, current := range []string{"1.100.0", "1.100.1", "2.0.0"} {
		if i, _ := r.selectAsset(current); i.Status != "current" {
			t.Fatal(current)
		}
	}
	for _, bad := range []string{"v1.2.3-beta", "v1.2", "3.4.5.6", "../1.0.0", "v1.2.03", "v256.0.0", "1.2.65536"} {
		if _, ok := versionNumber(bad); ok {
			t.Fatal(bad)
		}
	}
	for _, bad := range []func(*githubRelease){
		func(r *githubRelease) { r.Draft = true }, func(r *githubRelease) { r.Prerelease = true }, func(r *githubRelease) { r.Assets[0].Digest = "" }, func(r *githubRelease) { r.Assets[0].URL = "https://invalid.example/download" }, func(r *githubRelease) { r.Assets[0].Size = maxPackage + 1 }, func(r *githubRelease) { r.Assets = append(r.Assets, r.Assets[0]) },
	} {
		v := releaseFixture([]byte("zip"))
		bad(&v)
		if i, _ := v.selectAsset("0.19.0"); i.Status != "invalid" {
			t.Fatal("accepted invalid asset")
		}
	}
	for _, u := range []string{"http://github.com/", "https://github.com.invalid/", "https://example.test/", "https://github.com:1234/"} {
		req, _ := http.NewRequest("GET", u, nil)
		if releaseRedirect(req, nil) == nil {
			t.Fatal("unsafe redirect")
		}
	}
	if serviceCompatibility("0.18.0") != "upgrade" || serviceCompatibility("1.0.3") != "upgrade" || serviceCompatibility("1.1.0") != "upgrade" ||
		serviceCompatibility("1.2.4") != "upgrade" || serviceCompatibility(minimumNetwork) != "installed" || serviceCompatibility("bad") != "conflict" {
		t.Fatal("network version")
	}
}

func TestUpdateArchiveAndRollback(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, portableName)
	if e := os.WriteFile(exe, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	pack := func(names ...string) []byte {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for _, name := range names {
			w, e := z.Create(name)
			if e != nil {
				t.Fatal(e)
			}
			w.Write([]byte("payload"))
		}
		if e := z.Close(); e != nil {
			t.Fatal(e)
		}
		return buf.Bytes()
	}
	for _, raw := range [][]byte{pack("other.exe"), pack(strings.ToUpper(portableName), portableName), []byte("invalid")} {
		if _, e := extractUpdate(raw, releaseFixture(raw).Assets[0], dir); e == nil {
			t.Fatal("invalid ZIP accepted")
		}
	}
	raw := pack(portableName, "data/desktop.db", "../outside")
	if _, e := extractUpdate(raw, releaseFixture([]byte("wrong")).Assets[0], dir); e == nil {
		t.Fatal("bad digest")
	}
	candidate, e := extractUpdate(raw, releaseFixture(raw).Assets[0], dir)
	if e != nil {
		t.Fatal(e)
	}
	if matchesDesktop(candidate, "1.2.3") {
		t.Fatal("non-PE accepted")
	}
	if _, e = os.Stat(filepath.Join(dir, "data")); !os.IsNotExist(e) {
		t.Fatal("user directory touched")
	}
	if e = replaceDesktop(exe, candidate, func() error { return errors.New("launch failed") }); e == nil {
		t.Fatal("missing failure")
	}
	old, e := os.ReadFile(exe)
	if e != nil || string(old) != "original" {
		t.Fatal("rollback failed")
	}
}

// Exercise Windows rename semantics using only a test process in a temp dir.
func TestUpdateRunningImage(t *testing.T) {
	if os.Getenv("ZAKOPW_RENAME_CHILD") == "1" {
		if e := os.WriteFile("ready", nil, 0600); e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 200; i++ {
			if _, e := os.Stat("done"); e == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("rename timeout")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, portableName)
	self, _ := os.Executable()
	raw, e := os.ReadFile(self)
	if e != nil || os.WriteFile(exe, raw, 0700) != nil {
		t.Fatal("prepare test executable")
	}
	child := exec.CommandContext(t.Context(), exe, "-test.run=^TestUpdateRunningImage$")
	child.Env = append(os.Environ(), "ZAKOPW_RENAME_CHILD=1")
	child.Dir = dir
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		os.WriteFile(filepath.Join(dir, "done"), nil, 0600)
		if e := child.Wait(); e != nil {
			t.Error(e)
		}
	}()
	for i := 0; ; i++ {
		if _, e := os.Stat(filepath.Join(dir, "ready")); e == nil {
			break
		}
		if i > 150 {
			t.Fatal("child did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	next := filepath.Join(dir, "next.exe")
	if e := os.WriteFile(next, []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := replaceDesktop(exe, next, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	if data, _ := os.ReadFile(exe); string(data) != "new" {
		t.Fatal("new executable missing")
	}
}

func TestReleasePackage(t *testing.T) {
	path := os.Getenv("ZAKOPW_TEST_PACKAGE")
	if path == "" {
		t.Skip("requires staged Portable ZIP")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		t.Fatal(e)
	}
	expected := map[string]bool{portableName: true, "LICENSE.txt": true, "Proton-GPLv3.txt": true, "Xray-LICENSE.txt": true, "Wintun-LICENSE.txt": true, "simple-icons.txt": true}
	for _, file := range z.File {
		if !expected[file.Name] {
			t.Fatal("unexpected ZIP entry")
		}
		delete(expected, file.Name)
	}
	if len(expected) != 0 {
		t.Fatal("incomplete ZIP")
	}
	exe, e := extractUpdate(data, releaseFixture(data).Assets[0], t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	want := os.Getenv("RELEASE_VERSION")
	if !matchesDesktop(exe, want) || matchesDesktop(exe, "0.0.0.0") {
		t.Fatal("PE manifest/version mismatch", want)
	}
	msi, err := os.ReadFile(filepath.Join(filepath.Dir(path), "network", "network.msi"))
	if err != nil || len(msi) == 0 {
		t.Fatal("missing Network package")
	}
	image, err := os.ReadFile(exe)
	if err != nil || !bytes.Contains(image, msi) {
		t.Fatal("Portable does not embed the tested Network package")
	}
}

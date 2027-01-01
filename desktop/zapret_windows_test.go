package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestZapretArguments(t *testing.T) {
	const option = `--wf-raw-filter="(not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)"`
	for _, name := range []string{"winws.exe", "WINWS2.EXE", "zapret.exe", "zapret2.exe"} {
		if !zapretProcess(name) {
			t.Fatal(name)
		}
	}
	if zapretProcess("other-winws.exe") {
		t.Fatal("matched an unrelated process")
	}
	for _, tc := range []struct{ name, args, want string }{
		{"winws2.exe", option + " --wf-tcp-out=443", ""},
		{"WINWS2.EXE", "--wf-tcp-out=443", "missing"},
		{"zapret2.exe", "--wf-tcp-out=443", "missing"},
		{"winws.exe", "--wf-tcp=443", "legacy"},
		{"winws2.exe", `--wf-raw-filter="(tcp or udp) and (localAddr != 172.31.254.1 && localAddr != FD73:616B:6F70:0:0:0:0:1)"`, ""},
		{"winws2.exe", `--wf-raw-filter="not localAddr == 172.31.254.1"`, "custom"},
		{"winws2.exe", `--wf-raw-filter="not localAddr == 172.31.254.1 or not localAddr == fd73:616b:6f70::1"`, "custom"},
		{"winws2.exe", `--wf-raw-filter="localAddr == 172.31.254.1 and localAddr == fd73:616b:6f70::1"`, "custom"},
		{"winws2.exe", option + " " + option, "custom"},
		{"winws2.exe", "--wf-raw-filter=@filter.txt", "file"},
		{"winws.exe", `--wf-raw="(tcp or udp) and (localAddr != 172.31.254.1 and localAddr != fd73:616b:6f70::1)"`, ""},
		{"winws.exe", `--wf-raw="tcp or udp"`, "raw"},
		{"winws.exe", option, "legacy"},
		{"winws2.exe", "@strategy.txt", "custom"},
		{"winws2.exe", "", "unknown"},
	} {
		line := `"C:\Example Folder\` + tc.name + `" ` + tc.args
		if got := zapretArguments(tc.name, line, time.Time{}); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.name, tc.args, got, tc.want)
		}
	}
}

func TestZapretFilterFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local filter.txt")
	const filter = "(tcp or udp) and (not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)"
	for _, tc := range []struct{ data, want string }{
		{"\ufeff" + filter + "\r\n", ""}, {"tcp", "raw"}, {"", "file"}, {"tcp\x00", "file"},
		{string(make([]byte, 65537)), "file"},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		line := `winws.exe --wf-raw=@"` + path + `"`
		if got := zapretArguments("winws.exe", line, time.Time{}); got != tc.want {
			t.Fatalf("file result %q, want %q", got, tc.want)
		}
		if tc.want == "" {
			line = `winws2.exe --wf-raw-filter=@"` + path + `"`
			if zapretArguments("winws2.exe", line, time.Time{}) != "" ||
				zapretArguments("winws2.exe", line, time.Now().Add(-time.Hour)) != "changed" {
				t.Fatal("filter modification time")
			}
		}
	}
	for _, path := range []string{`\\server\share\filter.txt`, `\\.\pipe\example`, `C:\folder\filter.txt:stream`, `C:\NUL`, `relative.txt`} {
		if _, issue := readZapretFilter(path, time.Time{}); issue != "file" {
			t.Error("accepted unsupported filter location")
		}
	}
}

func TestZapretServiceConfig(t *testing.T) {
	const service = `"C:\Program Files\Example\winws2.exe" --wf-tcp-out=443`
	const option = ` --wf-raw-filter="(not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)"`
	for _, tc := range []struct {
		name, issue, saved string
		want               ZapretReport
	}{
		{"winws2.exe", "unknown", service, ZapretReport{Issue: "missing", Service: true}},
		{"winws2.exe", "unknown", service + option, ZapretReport{Issue: "saved", Service: true}},
		{"winws2.exe", "missing", service + option, ZapretReport{Issue: "missing"}},
		{"winws.exe", "unknown", service, ZapretReport{Issue: "unknown", Legacy: true}},
		{"winws.exe", "unknown", "winws.exe --wf-tcp=443", ZapretReport{Issue: "legacy", Service: true, Legacy: true}},
	} {
		if got := zapretReport(tc.name, tc.issue, tc.saved); got != tc.want {
			t.Errorf("got %+v, want %+v", got, tc.want)
		}
	}
}

func TestZapretReadOwnProcess(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := inspectZapret(uint32(os.Getpid()), filepath.Base(path)); got != "legacy" {
		t.Fatalf("failed to query test process arguments: %q", got)
	}
}

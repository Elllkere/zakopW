package main

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

func zapretProcess(name string) bool {
	switch strings.ToLower(name) {
	case "winws.exe", "winws2.exe", "zapret.exe", "zapret2.exe":
		return true
	}
	return false
}

// Recognize the documented exclusion, including when ANDed with another
// parenthesized filter. Never infer an exclusion from an address alone.
var filterTokens = regexp.MustCompile(`[()]|&&|\|\||\b(?:and|or)\b`)
var excludedAddress = regexp.MustCompile(`^(?:(?:not\s+|!\s*)localaddr\s*==|localaddr\s*!=)\s*([0-9a-f:.]+)$`)

func excludesTUN(filter string) bool {
	v4 := netip.MustParsePrefix(policy.Local4).Addr()
	v6 := netip.MustParsePrefix(policy.Local6).Addr()
	var check func(string, int) (bool, bool)
	check = func(s string, level int) (bool, bool) {
		s = strings.TrimSpace(s)
		if level > 24 || s == "" {
			return false, false
		}
		var four, six bool
		depth, start := 0, 0
		for _, span := range filterTokens.FindAllStringIndex(s, -1) {
			switch s[span[0]:span[1]] {
			case "(":
				depth++
			case ")":
				depth--
				if depth < 0 {
					return false, false
				}
			case "or", "||":
				if depth == 0 {
					return false, false
				}
			case "and", "&&":
				if depth == 0 {
					a, b := check(s[start:span[0]], level+1)
					four, six = four || a, six || b
					start = span[1]
				}
			}
		}
		if depth != 0 {
			return false, false
		}
		if start > 0 {
			a, b := check(s[start:], level+1)
			return four || a, six || b
		}
		if s[0] == '(' && s[len(s)-1] == ')' {
			return check(s[1:len(s)-1], level+1)
		}
		if m := excludedAddress.FindStringSubmatch(s); m != nil {
			ip, _ := netip.ParseAddr(m[1])
			return ip == v4, ip == v6
		}
		return false, false
	}
	four, six := check(strings.ToLower(filter), 0)
	return four && six
}

// A filter is read only from a named local file. Relative paths depend on
// another process's working directory, which can differ from its EXE folder.
func readZapretFilter(path string, started time.Time) (string, string) {
	const limit = 64 << 10
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 ||
		!filepath.IsLocal(path[3:]) || strings.Contains(path[3:], ":") || filepath.Clean(path) != path {
		return "", "file"
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", "file"
	}
	part := path[:3]
	for _, component := range strings.Split(path[3:], "\\") {
		part = filepath.Join(part, component)
		p, err := windows.UTF16PtrFromString(part)
		if err != nil {
			return "", "file"
		}
		attrs, err := windows.GetFileAttributes(p)
		if err != nil || attrs&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
			return "", "file"
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "file"
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return "", "file"
	}
	if !started.IsZero() && info.ModTime().After(started) {
		return "", "changed"
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || int64(len(data)) != info.Size() || !utf8.Valid(data) {
		return "", "file"
	}
	filter := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	if filter == "" || strings.ContainsRune(filter, 0) {
		return "", "file"
	}
	return filter, ""
}

func zapretArguments(name, line string, started time.Time) string {
	args, err := windows.DecomposeCommandLine(line)
	if err != nil || len(args) < 2 {
		return "unknown"
	}
	legacy := !strings.HasSuffix(strings.ToLower(name), "2.exe")
	var filter, option string
	for i := 1; i < len(args); i++ {
		key, value, assigned := strings.Cut(args[i], "=")
		if strings.HasPrefix(key, "@") {
			return "custom"
		}
		if key != "--wf-raw-filter" && key != "--wf-raw" {
			continue
		}
		if legacy && key == "--wf-raw-filter" {
			return "legacy"
		}
		if !assigned && i+1 < len(args) {
			i++
			value = args[i]
		}
		if filter != "" || value == "" {
			return "custom"
		}
		filter, option = value, key
	}
	if filter != "" {
		if path, ok := strings.CutPrefix(filter, "@"); ok {
			var issue string
			filter, issue = readZapretFilter(path, started)
			if issue != "" {
				return issue
			}
		}
		if excludesTUN(filter) {
			return ""
		}
		if option == "--wf-raw" {
			return "raw"
		}
		return "custom"
	}
	if !legacy {
		return "missing"
	}
	return "legacy"
}

func inspectZapret(pid uint32, name string) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseHandle(h)
	// Recheck the image on the opened handle in case the PID was reused.
	var path [4096]uint16
	n := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &n) != nil {
		return "unknown"
	}
	if !strings.EqualFold(filepath.Base(windows.UTF16ToString(path[:n])), name) {
		return ""
	}
	// ProcessCommandLineInformation returns a UNICODE_STRING followed by
	// its UTF-16 data. Keep the command line local to this check.
	var data struct {
		header windows.NTUnicodeString
		text   [32768]uint16
	}
	var size uint32
	err = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation,
		unsafe.Pointer(&data), uint32(unsafe.Sizeof(data)), &size)
	length := data.header.Length
	if err != nil || data.header.Buffer != &data.text[0] || length%2 != 0 ||
		size < uint32(unsafe.Offsetof(data.text))+uint32(length) {
		return "unknown"
	}
	var created, exited, kernel, user windows.Filetime
	var started time.Time
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		started = time.Unix(0, created.Nanoseconds())
	}
	return zapretArguments(name, windows.UTF16ToString(data.text[:length/2]), started)
}

// Only the matching running service is opened. Its saved configuration
// can differ from the arguments of the current process until a restart.
func zapretServiceLine(pid uint32) string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return ""
	}
	defer windows.CloseServiceHandle(scm)
	buf := make([]byte, 256<<10)
	var resume, count, needed uint32
	for {
		err = windows.EnumServicesStatusEx(scm, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32_OWN_PROCESS,
			windows.SERVICE_ACTIVE, &buf[0], uint32(len(buf)), &needed, &count, &resume, nil)
		if err != nil && err != windows.ERROR_MORE_DATA {
			return ""
		}
		for _, row := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count) {
			if row.ServiceStatusProcess.ProcessId != pid || row.ServiceStatusProcess.CurrentState != windows.SERVICE_RUNNING {
				continue
			}
			service, err := windows.OpenService(scm, row.ServiceName, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
			if err != nil {
				return ""
			}
			defer windows.CloseServiceHandle(service)
			var config [8192]byte
			cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&config[0]))
			if windows.QueryServiceConfig(service, cfg, uint32(len(config)), &needed) != nil {
				return ""
			}
			var current windows.SERVICE_STATUS_PROCESS
			if windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&current)),
				uint32(unsafe.Sizeof(current)), &needed) != nil || current.ProcessId != pid || current.CurrentState != windows.SERVICE_RUNNING {
				return ""
			}
			return windows.UTF16PtrToString(cfg.BinaryPathName)
		}
		if err == nil || count == 0 {
			return ""
		}
	}
}

type ZapretReport struct {
	Issue   string
	Legacy  bool
	Service bool
}

func zapretReport(name, issue, saved string) ZapretReport {
	report := ZapretReport{Issue: issue, Legacy: !strings.HasSuffix(strings.ToLower(name), "2.exe")}
	if issue != "unknown" || saved == "" {
		return report
	}
	args, err := windows.DecomposeCommandLine(saved)
	if err != nil || len(args) < 2 || !strings.EqualFold(filepath.Base(args[0]), name) {
		return report
	}
	report.Service = true
	report.Issue = zapretArguments(name, saved, time.Time{})
	if report.Issue == "" {
		report.Issue = "saved"
	}
	return report
}

// ZapretStatus exposes only fixed results, never paths or arguments.
func (a *App) ZapretStatus() ZapretReport {
	if desk.ControlDisabled() || a.exiting.Load() {
		return ZapretReport{}
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ZapretReport{}
	}
	defer windows.CloseHandle(snapshot)
	var row windows.ProcessEntry32
	row.Size = uint32(unsafe.Sizeof(row))
	var status ZapretReport
	priority := map[string]int{"saved": 1, "unknown": 2, "file": 2, "changed": 3, "custom": 3, "raw": 3, "legacy": 3, "missing": 4}
	for err = windows.Process32First(snapshot, &row); err == nil; err = windows.Process32Next(snapshot, &row) {
		name := windows.UTF16ToString(row.ExeFile[:])
		if !zapretProcess(name) {
			continue
		}
		issue := inspectZapret(row.ProcessID, name)
		var saved string
		if issue == "unknown" {
			saved = zapretServiceLine(row.ProcessID)
		}
		result := zapretReport(name, issue, saved)
		if priority[result.Issue] > priority[status.Issue] {
			status = result
		}
	}
	return status
}

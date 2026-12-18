package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"zakopw/internal/policy"
)

// WFP ALE_APP_ID is a path. Only query image paths for explicitly requested
// basenames, and verify them a second time in case a PID has been reused.
// Keep discovered paths until Reload so subsequent launches are covered.
func discoverApps(p policy.Plan) (policy.Plan, error) {
	if len(p.ProcessNames) == 0 {
		return p, nil
	}
	snapshot, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		return p, e
	}
	defer windows.CloseHandle(snapshot)
	known := map[string]bool{}
	for _, s := range p.Processes {
		known[strings.ToLower(s)] = true
	}
	var row windows.ProcessEntry32
	row.Size = uint32(unsafe.Sizeof(row))
	var added []string
	var buf [4096]uint16
	for e = windows.Process32First(snapshot, &row); e == nil; e = windows.Process32Next(snapshot, &row) {
		name := strings.ToLower(windows.UTF16ToString(row.ExeFile[:]))
		if !slices.Contains(p.ProcessNames, name) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, row.ProcessID)
		if err != nil {
			continue
		}
		n := uint32(len(buf))
		err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		windows.CloseHandle(h)
		if err != nil {
			continue
		}
		path := windows.UTF16ToString(buf[:n])
		key := strings.ToLower(path)
		if known[key] || filepath.Base(key) != name {
			continue
		}
		known[key] = true
		added = append(added, path)
	}
	if !errors.Is(e, windows.ERROR_NO_MORE_FILES) {
		return p, e
	}
	if len(added) == 0 && len(known) <= 32 {
		return p, nil
	}
	slices.Sort(added)
	next := p
	next.Processes = append(slices.Clone(p.Processes), added...)
	next.Processes = dropMissingNamed(p, next.Processes)
	if len(next.Processes) > 32 {
		return p, fmt.Errorf("more than 32 discovered applications")
	}
	if _, e := policy.Compile(policy.Config{Mode: "selective", Resolver: p.Resolver, Server: p.Server, Processes: next.Processes}); e != nil {
		return p, e
	}
	return next, nil
}

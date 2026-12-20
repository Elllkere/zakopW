package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"zakopw/internal/layout"

	"golang.org/x/sys/windows/registry"
	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

type ownerKey struct{}

func cacheFor(ctx context.Context) string {
	if owner, ok := ctx.Value(ownerKey{}).(string); ok {
		return filepath.Join(layout.Runtime(), "exe-"+owner+".json")
	}
	return appCachePath()
}
func lookupFor(ctx context.Context) func(string) []string {
	owner, _ := ctx.Value(ownerKey{}).(string)
	return func(name string) []string { return installedFor(name, owner) }
}

// The service reads the owner's loaded hive instead of LocalSystem's HKCU.
// Only inspect requested EXE names. Never execute registry commands.
func installedFor(name, owner string) []string {
	var paths []string
	user := registry.CURRENT_USER
	local, _ := os.UserCacheDir()
	if owner != "" {
		local = ""
		user = 0
		if k, e := registry.OpenKey(registry.USERS, owner, registry.READ); e == nil {
			user = k
			defer k.Close()
		}
		if k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+owner, registry.QUERY_VALUE); e == nil {
			if path, _, e := k.GetStringValue("ProfileImagePath"); e == nil && filepath.IsAbs(path) {
				local = filepath.Join(path, "AppData", "Local")
			}
			k.Close()
		}
	}
	for _, root := range []registry.Key{user, registry.LOCAL_MACHINE} {
		if root == 0 {
			continue
		}
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			k, e := registry.OpenKey(root, "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\"+name, registry.QUERY_VALUE|view)
			if e != nil {
				continue
			}
			v, kind, e := k.GetStringValue("")
			k.Close()
			if e == nil && kind == registry.EXPAND_SZ {
				v, e = registry.ExpandString(v)
			}
			if e == nil {
				paths = append(paths, strings.Trim(strings.TrimSpace(v), "\""))
			}
		}
	}
	stem := strings.TrimSuffix(name, ".exe")
	if stem == "" || stem == "." || stem == ".." {
		return paths
	}
	if local != "" {
		paths = append(paths, filepath.Join(local, stem, name), filepath.Join(local, "Programs", stem, name))
		if name == "discord.exe" || name == "discordptb.exe" || name == "discordcanary.exe" {
			base := filepath.Join(local, stem)
			dirs, _ := os.ReadDir(base)
			for _, d := range dirs {
				if d.IsDir() && strings.HasPrefix(d.Name(), "app-") {
					paths = append(paths, filepath.Join(base, d.Name(), name))
				}
			}
		}
	}
	return paths
}

func appCachePath() string {
	root, e := desk.Root()
	if e != nil {
		return ""
	}
	return filepath.Join(root, "exe-paths.json")
}

func preloadApps(p policy.Plan, file string, find func(string) []string) policy.Plan {
	if len(p.ProcessNames) == 0 {
		return p
	}
	p.Processes = dropMissingNamed(p, p.Processes)
	var cached []string
	if info, e := os.Stat(file); e == nil && info.Size() < 512*1024 {
		if data, e := os.ReadFile(file); e == nil {
			_ = json.Unmarshal(data, &cached)
		}
	}
	for _, name := range p.ProcessNames {
		cached = append(cached, find(name)...)
	}
	known := map[string]bool{}
	for _, path := range p.Processes {
		known[strings.ToLower(path)] = true
	}
	var add []string
	for _, path := range cached {
		key := strings.ToLower(path)
		if known[key] || !slices.Contains(p.ProcessNames, filepath.Base(key)) {
			continue
		}
		if _, e := policy.Compile(policy.Config{Mode: "selective", Resolver: p.Resolver, Server: p.Server, Processes: []string{path}}); e != nil {
			continue
		}
		if st, e := os.Stat(path); e != nil || !st.Mode().IsRegular() {
			continue
		}
		known[key] = true
		add = append(add, path)
	}
	slices.Sort(add)
	p.Processes = append(p.Processes, add...)
	return p
}

func dropMissingNamed(p policy.Plan, paths []string) []string {
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
		if !slices.Contains(p.ProcessNames, strings.ToLower(filepath.Base(path))) {
			return false
		}
		_, e := os.Stat(path)
		return os.IsNotExist(e)
	})
}

func rememberApps(p policy.Plan, file string) {
	if file == "" || p.Rules == nil {
		return
	}
	paths := []string{}
	for _, path := range p.Processes {
		if slices.Contains(p.ProcessNames, strings.ToLower(filepath.Base(path))) {
			paths = append(paths, path)
		}
	}
	data, e := json.Marshal(paths)
	if e != nil {
		return
	}
	if old, e := os.ReadFile(file); e == nil && string(old) == string(data) {
		return
	}
	f, e := os.CreateTemp(filepath.Dir(file), "exe-paths-*.tmp")
	if e != nil {
		return
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if f.Close() == nil && e == nil {
		_ = os.Rename(f.Name(), file)
	}
}

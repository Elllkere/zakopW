//go:build !portable

package main

func networkPackageVersion() string { return "" }

func setupCommand([]string) bool         { return false }
func (a *App) NetworkService() string    { return "" }
func (a *App) SetupNetwork(string) error { return unavailable }

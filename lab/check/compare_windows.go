package main

import "zakopw/internal/policy"

// Same gateway, hosts and HTTPS requests. Only the domain list changes.
func compareQUIC() error {
	note("COMPARE start")
	snapshot("before")
	check := func(phase string, active bool) {
		for _, p := range [][2]string{{"tcp", "discord.com"}, {"h3", "www.google.com"}, {"ws", "gateway.discord.gg"}, {"tcp", "www.cloudflare.com"}, {"tcp", "www.microsoft.com"}} {
			if err := liveProbe(phase, p[0], p[1], active); err != nil {
				bad("%s %s %v", phase, p[1], err)
			}
		}
	}
	check("before", false)
	if err := livePhase(policy.Fake4, true, func() { check("active", true) }); err != nil {
		return err
	}
	snapshot("between")
	if err := livePhase(policy.Fake4, false, func() { check("control", true) }); err != nil {
		return err
	}
	snapshot("after")
	check("after", false)
	note("COMPARE done")
	return nil
}

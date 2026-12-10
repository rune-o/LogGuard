package main

import (
	"sync"
	"time"
)

// rateWindow is the fixed window used for flood counting. Deliberately a
// fixed (not sliding) window: approximate, like the external averaging
// approach it replaces, and cheap enough to run on every proxied request
// across 62 hosts.
const rateWindow = 60 * time.Second

type rateCounter struct {
	windowStart time.Time
	count       int
}

var (
	rateMu  sync.Mutex
	rateMap = make(map[string]*rateCounter)
)

// checkRate increments the counter for key (one per client-IP + hostname
// pair, so one legitimate client hammering one app doesn't get confused with
// a flood spread across many hosts, and vice versa) and reports whether it
// has now exceeded limit requests within the current window.
func checkRate(key string, limit int) bool {
	if limit <= 0 {
		return false
	}
	now := time.Now()
	rateMu.Lock()
	defer rateMu.Unlock()
	c, ok := rateMap[key]
	if !ok || now.Sub(c.windowStart) >= rateWindow {
		rateMap[key] = &rateCounter{windowStart: now, count: 1}
		return false
	}
	c.count++
	return c.count > limit
}

// startRateCleanup periodically forgets counters for clients that have gone
// quiet, so rateMap doesn't grow without bound as new client IPs show up.
func startRateCleanup() {
	go func() {
		for {
			time.Sleep(5 * time.Minute)
			cutoff := time.Now().Add(-10 * time.Minute)
			rateMu.Lock()
			for k, c := range rateMap {
				if c.windowStart.Before(cutoff) {
					delete(rateMap, k)
				}
			}
			rateMu.Unlock()
		}
	}()
}

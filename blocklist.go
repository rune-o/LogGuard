package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const abuseIPDBBlacklistURL = "https://api.abuseipdb.com/api/v2/blacklist"

// AbuseIPDB's free tier caps the /blacklist endpoint specifically at 5
// requests/day (confirmed from the account dashboard -- much stricter than
// the general 1,000/day check/report quota). blocklistMinInterval is the
// hard floor on how often startBlocklistRefresher will call out, regardless
// of what's configured: 6h means at most 4 calls/day, safely under the cap
// even with manual testing or a misconfigured low value.
const blocklistMinInterval = 6 * time.Hour

var abuseIPDBHTTPClient = &http.Client{Timeout: 30 * time.Second}

// blocklistCache holds the most recently fetched public blocklist in memory.
// The real-time sniff handler reads this on every request, so lookups must
// stay a plain map read -- never a network call per request.
type blocklistCache struct {
	mu          sync.RWMutex
	ips         map[string]string // ip -> human-readable reason, e.g. "AbuseIPDB confidence 100"
	fetchedAt   time.Time         // last successful refresh
	lastAttempt time.Time         // last attempt, success or failure
	lastErr     string
}

var globalBlocklist = &blocklistCache{ips: map[string]string{}}

func (c *blocklistCache) lookup(ip string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	reason, ok := c.ips[ip]
	return reason, ok
}

// ipsCopy returns a snapshot of the cached IPs, for comparing against
// Zoraxy's own blacklist (how much of this list is genuinely new coverage
// vs. IPs the rule engine already caught).
func (c *blocklistCache) ipsCopy() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, 0, len(c.ips))
	for ip := range c.ips {
		out = append(out, ip)
	}
	return out
}

func (c *blocklistCache) set(ips map[string]string, fetchErr error) {
	c.mu.Lock()
	c.lastAttempt = time.Now()
	if fetchErr != nil {
		c.lastErr = fetchErr.Error()
	} else {
		c.ips = ips
		c.fetchedAt = c.lastAttempt
		c.lastErr = ""
	}
	c.mu.Unlock()
	c.persist()
}

func (c *blocklistCache) snapshot() (count int, fetchedAt, lastAttempt time.Time, lastErr string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.ips), c.fetchedAt, c.lastAttempt, c.lastErr
}

// blocklistCacheFile is the on-disk shape of the cache, persisted next to
// logguard-settings.json/logguard-history.json so a container restart (which
// happens often during normal plugin development/deploys) doesn't lose the
// last-attempt timestamp and force an immediate re-fetch -- that's exactly
// what blew through AbuseIPDB's 5-requests/day quota on the blacklist
// endpoint on day one.
type blocklistCacheFile struct {
	IPs         map[string]string `json:"ips"`
	FetchedAt   time.Time         `json:"fetched_at"`
	LastAttempt time.Time         `json:"last_attempt"`
	LastErr     string            `json:"last_error"`
}

func blocklistCachePath() string { return filepath.Join(dataDir(), "logguard-blocklist-cache.json") }

func (c *blocklistCache) persist() {
	c.mu.RLock()
	ipsCopy := make(map[string]string, len(c.ips))
	for k, v := range c.ips {
		ipsCopy[k] = v
	}
	f := blocklistCacheFile{IPs: ipsCopy, FetchedAt: c.fetchedAt, LastAttempt: c.lastAttempt, LastErr: c.lastErr}
	c.mu.RUnlock()

	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(blocklistCachePath(), data, 0644)
}

// loadBlocklistCacheFromDisk restores a previously persisted cache at
// startup, before the refresher's first interval check, so a restart resumes
// the existing refresh schedule instead of restarting it from zero.
func loadBlocklistCacheFromDisk() {
	data, err := os.ReadFile(blocklistCachePath())
	if err != nil {
		return
	}
	var f blocklistCacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		return
	}
	globalBlocklist.mu.Lock()
	defer globalBlocklist.mu.Unlock()
	if f.IPs == nil {
		f.IPs = map[string]string{}
	}
	globalBlocklist.ips = f.IPs
	globalBlocklist.fetchedAt = f.FetchedAt
	globalBlocklist.lastAttempt = f.LastAttempt
	globalBlocklist.lastErr = f.LastErr
}

type abuseIPDBResponse struct {
	Data []struct {
		IPAddress            string `json:"ipAddress"`
		AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
	} `json:"data"`
}

// fetchAbuseIPDBBlacklist downloads AbuseIPDB's current high-confidence
// malicious-IP blacklist (free tier: up to 10,000 of their highest-confidence
// reported IPs). Call sparingly: this specific endpoint is capped at 5
// requests/day on the free tier, far stricter than their general check/report
// quota -- see blocklistMinInterval.
func fetchAbuseIPDBBlacklist(apiKey string) (map[string]string, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("no AbuseIPDB API key configured")
	}
	req, err := http.NewRequest(http.MethodGet, abuseIPDBBlacklistURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := abuseIPDBHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		snippet := string(body)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return nil, fmt.Errorf("abuseipdb returned %d: %s", resp.StatusCode, snippet)
	}

	var parsed abuseIPDBResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("unexpected abuseipdb response shape: %w", err)
	}
	out := make(map[string]string, len(parsed.Data))
	for _, e := range parsed.Data {
		out[e.IPAddress] = fmt.Sprintf("AbuseIPDB confidence %d", e.AbuseConfidenceScore)
	}
	return out, nil
}

// startBlocklistRefresher polls settings every minute (cheap: local file read)
// so toggling blocklist mode or saving a new key takes effect quickly, but
// only actually calls out to AbuseIPDB once per configured interval, floored
// at blocklistMinInterval regardless of configuration. Failed attempts are
// rate-limited the same way, so a bad key (or an exhausted daily quota)
// doesn't keep retrying every minute.
func startBlocklistRefresher() {
	loadBlocklistCacheFromDisk()
	go func() {
		for {
			settings := loadSettings()
			on := settings.BlocklistMode == liveModeMonitor || settings.BlocklistMode == liveModeEnforce
			if on && settings.AbuseIPDBKey != "" {
				interval := time.Duration(settings.BlocklistRefreshMinutes) * time.Minute
				if interval < blocklistMinInterval {
					interval = blocklistMinInterval
				}
				_, _, lastAttempt, _ := globalBlocklist.snapshot()
				if lastAttempt.IsZero() || time.Since(lastAttempt) >= interval {
					ips, err := fetchAbuseIPDBBlacklist(settings.AbuseIPDBKey)
					globalBlocklist.set(ips, err)
					if settings.Debug {
						if err != nil {
							fmt.Println("[logguard] blocklist refresh failed:", err)
						} else {
							fmt.Printf("[logguard] blocklist refreshed: %d IPs\n", len(ips))
						}
					}
				}
			}
			time.Sleep(60 * time.Second)
		}
	}()
}

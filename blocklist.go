package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const abuseIPDBBlacklistURL = "https://api.abuseipdb.com/api/v2/blacklist"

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
	defer c.mu.Unlock()
	c.lastAttempt = time.Now()
	if fetchErr != nil {
		c.lastErr = fetchErr.Error()
		return
	}
	c.ips = ips
	c.fetchedAt = c.lastAttempt
	c.lastErr = ""
}

func (c *blocklistCache) snapshot() (count int, fetchedAt, lastAttempt time.Time, lastErr string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.ips), c.fetchedAt, c.lastAttempt, c.lastErr
}

type abuseIPDBResponse struct {
	Data []struct {
		IPAddress            string `json:"ipAddress"`
		AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
	} `json:"data"`
}

// fetchAbuseIPDBBlacklist downloads AbuseIPDB's current high-confidence
// malicious-IP blacklist (free tier: their highest-confidence reported IPs,
// refreshed roughly every 24h on their end).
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
// only actually calls out to AbuseIPDB once per configured interval (minimum
// 15 minutes, since their own list only updates roughly once a day anyway).
// Failed attempts are rate-limited the same way, so a bad key doesn't hammer
// their API every minute forever.
func startBlocklistRefresher() {
	go func() {
		for {
			settings := loadSettings()
			on := settings.BlocklistMode == liveModeMonitor || settings.BlocklistMode == liveModeEnforce
			if on && settings.AbuseIPDBKey != "" {
				interval := time.Duration(settings.BlocklistRefreshMinutes) * time.Minute
				if interval < 15*time.Minute {
					interval = 15 * time.Minute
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

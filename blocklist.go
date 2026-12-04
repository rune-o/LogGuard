package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const abuseIPDBBlacklistURL = "https://api.abuseipdb.com/api/v2/blacklist"
const fireholLevel1URL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"

// AbuseIPDB's free tier caps the /blacklist endpoint specifically at 5
// requests/day (confirmed from the account dashboard -- much stricter than
// the general 1,000/day check/report quota). abuseIPDBMinInterval is the
// hard floor on how often startBlocklistRefresher will call out, regardless
// of what's configured: 6h means at most 4 calls/day, safely under the cap
// even with manual testing or a misconfigured low value.
const abuseIPDBMinInterval = 6 * time.Hour

// FireHOL has no documented rate limit and the refresher uses a conditional
// GET (If-Modified-Since), so most polls cost a cheap 304 when the list
// hasn't changed -- its own project suggests polling roughly every 10
// minutes, which is this floor. Its own data still only changes ~daily, so
// this mainly bounds worst-case staleness, not bandwidth.
const fireholMinInterval = 10 * time.Minute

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

// publicBlocklistLookup checks every source that feeds the single "Public
// Blocklist" engine (its one off/monitor/enforce switch covers all of them).
// Sources are independent underneath -- one being stale or erroring never
// affects the other -- but present as one combined signal to sniffHandler.
func publicBlocklistLookup(ip string) (string, bool) {
	if reason, ok := globalBlocklist.lookup(ip); ok {
		return reason, true
	}
	if reason, ok := fireholCache.lookup(ip); ok {
		return reason, true
	}
	return "", false
}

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
// quota -- see abuseIPDBMinInterval.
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

// cidrEntry is one parsed network from a CIDR-based public list (FireHOL
// publishes subnets, not individual IPs).
type cidrEntry struct {
	Net    *net.IPNet
	Reason string
}

// cidrBlocklistCache mirrors blocklistCache's shape but for CIDR-range
// sources, plus lastModified for conditional GETs (FireHOL's own suggested
// usage pattern, to avoid re-downloading the file when it hasn't changed).
type cidrBlocklistCache struct {
	mu           sync.RWMutex
	entries      []cidrEntry
	fetchedAt    time.Time
	lastAttempt  time.Time
	lastErr      string
	lastModified string
}

var fireholCache = &cidrBlocklistCache{}

func (c *cidrBlocklistCache) lookup(ip string) (string, bool) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, e := range c.entries {
		if e.Net.Contains(parsed) {
			return e.Reason, true
		}
	}
	return "", false
}

func (c *cidrBlocklistCache) snapshot() (count int, fetchedAt, lastAttempt time.Time, lastErr string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries), c.fetchedAt, c.lastAttempt, c.lastErr
}

func (c *cidrBlocklistCache) getLastModified() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastModified
}

// update records a fetch attempt. notModified is true for a 304 response
// (the list hasn't changed since lastModified): that still counts as a
// successful, fresh check, just with the existing entries kept as-is.
func (c *cidrBlocklistCache) update(entries []cidrEntry, lastModified string, notModified bool, fetchErr error) {
	c.mu.Lock()
	c.lastAttempt = time.Now()
	if fetchErr != nil {
		c.lastErr = fetchErr.Error()
	} else {
		c.lastErr = ""
		c.fetchedAt = c.lastAttempt
		if !notModified {
			c.entries = entries
			if lastModified != "" {
				c.lastModified = lastModified
			}
		}
	}
	c.mu.Unlock()
	c.persist()
}

type cidrEntryFile struct {
	CIDR   string `json:"cidr"`
	Reason string `json:"reason"`
}

type cidrBlocklistCacheFile struct {
	Entries      []cidrEntryFile `json:"entries"`
	FetchedAt    time.Time       `json:"fetched_at"`
	LastAttempt  time.Time       `json:"last_attempt"`
	LastErr      string          `json:"last_error"`
	LastModified string          `json:"last_modified"`
}

func fireholCachePath() string { return filepath.Join(dataDir(), "logguard-firehol-cache.json") }

func (c *cidrBlocklistCache) persist() {
	c.mu.RLock()
	entriesCopy := make([]cidrEntryFile, 0, len(c.entries))
	for _, e := range c.entries {
		entriesCopy = append(entriesCopy, cidrEntryFile{CIDR: e.Net.String(), Reason: e.Reason})
	}
	f := cidrBlocklistCacheFile{
		Entries: entriesCopy, FetchedAt: c.fetchedAt, LastAttempt: c.lastAttempt,
		LastErr: c.lastErr, LastModified: c.lastModified,
	}
	c.mu.RUnlock()

	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(fireholCachePath(), data, 0644)
}

func loadFireholCacheFromDisk() {
	data, err := os.ReadFile(fireholCachePath())
	if err != nil {
		return
	}
	var f cidrBlocklistCacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		return
	}
	entries := make([]cidrEntry, 0, len(f.Entries))
	for _, e := range f.Entries {
		if _, n, err := net.ParseCIDR(e.CIDR); err == nil {
			entries = append(entries, cidrEntry{Net: n, Reason: e.Reason})
		}
	}
	fireholCache.mu.Lock()
	defer fireholCache.mu.Unlock()
	fireholCache.entries = entries
	fireholCache.fetchedAt = f.FetchedAt
	fireholCache.lastAttempt = f.LastAttempt
	fireholCache.lastErr = f.LastErr
	fireholCache.lastModified = f.LastModified
}

// fetchFireHOLLevel1 downloads FireHOL's level1 aggregated blocklist: curated
// for "maximum protection, minimum false positives" from authoritative
// sources (Spamhaus DROP/EDROP, dshield's top attackers, Feodo botnet C2
// servers, fullbogons). No API key and no documented rate limit, but this
// uses a conditional GET (If-Modified-Since) to avoid re-downloading the
// ~4,000-entry file when it hasn't changed, per the project's own suggested
// usage. The list includes private/bogon ranges (10.0.0.0/8 etc.) -- harmless
// here since isLANOrReserved already excludes those before any engine runs.
func fetchFireHOLLevel1(ifModifiedSince string) (entries []cidrEntry, lastModified string, notModified bool, err error) {
	req, err := http.NewRequest(http.MethodGet, fireholLevel1URL, nil)
	if err != nil {
		return nil, "", false, err
	}
	if ifModifiedSince != "" {
		req.Header.Set("If-Modified-Since", ifModifiedSince)
	}
	resp, err := abuseIPDBHTTPClient.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, ifModifiedSince, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		snippet := string(body)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return nil, "", false, fmt.Errorf("firehol returned %d: %s", resp.StatusCode, snippet)
	}

	var out []cidrEntry
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, ipnet, parseErr := net.ParseCIDR(line)
		if parseErr != nil {
			// Tolerate a bare IP with no mask by treating it as a single host.
			if ip := net.ParseIP(line); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				_, ipnet, parseErr = net.ParseCIDR(fmt.Sprintf("%s/%d", line, bits))
			}
			if parseErr != nil {
				continue // skip a line we can't parse rather than failing the whole fetch
			}
		}
		out = append(out, cidrEntry{Net: ipnet, Reason: "FireHOL level1 (" + line + ")"})
	}
	if err := scanner.Err(); err != nil {
		return nil, "", false, err
	}
	return out, resp.Header.Get("Last-Modified"), false, nil
}

// startBlocklistRefresher polls settings every minute (cheap: local file read)
// so toggling blocklist mode or saving a new key takes effect quickly, but
// only actually calls out to each source once per its own configured
// interval, independently floored (abuseIPDBMinInterval, fireholMinInterval)
// regardless of configuration. Failed attempts are rate-limited the same
// way, so a bad key (or an exhausted daily quota) doesn't keep retrying
// every minute.
func startBlocklistRefresher() {
	loadBlocklistCacheFromDisk()
	loadFireholCacheFromDisk()
	go func() {
		for {
			settings := loadSettings()
			on := settings.BlocklistMode == liveModeMonitor || settings.BlocklistMode == liveModeEnforce
			if on {
				if settings.AbuseIPDBKey != "" {
					abInterval := time.Duration(settings.BlocklistRefreshMinutes) * time.Minute
					if abInterval < abuseIPDBMinInterval {
						abInterval = abuseIPDBMinInterval
					}
					_, _, lastAttempt, _ := globalBlocklist.snapshot()
					if lastAttempt.IsZero() || time.Since(lastAttempt) >= abInterval {
						ips, err := fetchAbuseIPDBBlacklist(settings.AbuseIPDBKey)
						globalBlocklist.set(ips, err)
						if settings.Debug {
							if err != nil {
								fmt.Println("[logguard] AbuseIPDB refresh failed:", err)
							} else {
								fmt.Printf("[logguard] AbuseIPDB refreshed: %d IPs\n", len(ips))
							}
						}
					}
				}

				// FireHOL needs no key and has its own, much shorter interval
				// floor -- no rate limit to respect, and conditional GET makes
				// frequent polling cheap even though the list itself only
				// changes roughly daily.
				fhInterval := time.Duration(settings.FireholRefreshMinutes) * time.Minute
				if fhInterval < fireholMinInterval {
					fhInterval = fireholMinInterval
				}
				_, _, fhLastAttempt, _ := fireholCache.snapshot()
				if fhLastAttempt.IsZero() || time.Since(fhLastAttempt) >= fhInterval {
					entries, lastModified, notModified, err := fetchFireHOLLevel1(fireholCache.getLastModified())
					fireholCache.update(entries, lastModified, notModified, err)
					if settings.Debug {
						if err != nil {
							fmt.Println("[logguard] FireHOL refresh failed:", err)
						} else if notModified {
							fmt.Println("[logguard] FireHOL unchanged since last fetch (304)")
						} else {
							fmt.Printf("[logguard] FireHOL refreshed: %d subnets\n", len(entries))
						}
					}
				}
			}
			time.Sleep(60 * time.Second)
		}
	}()
}

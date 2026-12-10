package main

import "time"

// AccessRule mirrors Zoraxy's src/mod/access.AccessRule struct exactly (field names,
// not tags, are what encoding/json uses on both sides since Zoraxy's struct has no
// json tags). Keep this in sync with Zoraxy's own struct if it ever changes shape.
type AccessRule struct {
	ID                             string
	Name                           string
	Desc                           string
	BlacklistEnabled               bool
	WhitelistEnabled               bool
	WhitelistAllowLocalAndLoopback bool
	TrustProxyHeadersOnly          bool
	WhiteListCountryCode           map[string]string
	WhiteListIP                    map[string]string
	BlackListContryCode            map[string]string // sic: typo kept to match Zoraxy's on-disk field
	BlackListIP                    map[string]string
}

// Live protection mode for the real-time dynamic-capture layer.
const (
	liveModeOff     = "off"     // dynamic capture always skips; no edge blocking
	liveModeMonitor = "monitor" // matches are logged but traffic is let through
	liveModeEnforce = "enforce" // matches are blocked at the edge and blacklisted live
)

// Settings is LogGuard's own configuration, persisted next to the plugin binary.
type Settings struct {
	LogFolder               string   `json:"log_folder"`
	AccessRuleFile          string   `json:"access_rule_file"`
	RestartMethod           string   `json:"restart_method"` // "docker" | "command" | "none"
	DockerSocket            string   `json:"docker_socket"`
	ContainerName           string   `json:"container_name"`
	RestartCommand          string   `json:"restart_command"` // shell command run when RestartMethod is "command"
	ScoreThreshold          int      `json:"score_threshold"`
	CustomBadPaths          []string `json:"custom_bad_paths"`
	ExcludeIPs              []string `json:"exclude_ips"`    // IPs/CIDRs the user never wants auto-flagged
	LiveMode                string   `json:"live_mode"`      // "off" | "monitor" | "enforce" -- curated rule engine
	BlocklistMode           string   `json:"blocklist_mode"` // "off" | "monitor" | "enforce" -- public IP-reputation list, independent of LiveMode
	AbuseIPDBKey            string   `json:"abuseipdb_key"`
	BlocklistRefreshMinutes int      `json:"blocklist_refresh_minutes"` // AbuseIPDB-specific (name kept for backward compat)
	FireholRefreshMinutes   int      `json:"firehol_refresh_minutes"`
	RateLimitMode           string   `json:"rate_limit_mode"`        // "off" | "monitor" | "enforce" -- per (IP, host) request-flood detector
	RateLimitPerMinute      int      `json:"rate_limit_per_minute"`  // requests/minute from one IP to one host before it's flagged
	ExternalMode            string   `json:"external_mode"`          // "off" | "monitor" | "enforce" -- IPs reported by POST /api/report
	ExternalToken           string   `json:"external_token"`         // shared secret required on POST /api/report; empty means the endpoint refuses everything
	Debug                   bool     `json:"debug"`                  // print every sniff decision to stdout (docker logs)
	HistoryRetentionDays    int      `json:"history_retention_days"` // how many days of history to keep when HistoryKeepForever is false
	HistoryKeepForever      bool     `json:"history_keep_forever"`   // if true, history is never pruned regardless of HistoryRetentionDays
}

func defaultSettings() Settings {
	return Settings{
		LogFolder:               "/opt/zoraxy/config/log",
		AccessRuleFile:          "/opt/zoraxy/config/conf/access/default.json",
		RestartMethod:           restartMethodDocker,
		DockerSocket:            "/var/run/docker.sock",
		ContainerName:           "zoraxy",
		ScoreThreshold:          30,
		CustomBadPaths:          []string{},
		ExcludeIPs:              []string{},
		LiveMode:                liveModeMonitor,
		BlocklistMode:           liveModeMonitor,
		BlocklistRefreshMinutes: 720, // 12h: 2 calls/day, well under AbuseIPDB's 5/day cap on this endpoint
		FireholRefreshMinutes:   60,  // 1h: no rate limit on this source, conditional GET keeps it cheap
		RateLimitMode:           liveModeMonitor,
		RateLimitPerMinute:      120,
		ExternalMode:            liveModeMonitor,
		HistoryRetentionDays:    180,
	}
}

// LogFile describes one discovered log file for the UI's file picker.
type LogFile struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
	Gzip    bool   `json:"gzip"`
}

// Candidate is one IP flagged by a scan, with the evidence behind its score.
type Candidate struct {
	IP              string   `json:"ip"`
	Score           int      `json:"score"`
	TotalRequests   int      `json:"total_requests"`
	Status404       int      `json:"status_404"`
	ExploitHits     int      `json:"exploit_hits"`
	ExploitPatterns []string `json:"exploit_patterns"`
	InjectionHits   int      `json:"injection_hits"`
	ExploitBlocked  int      `json:"exploit_blocked_tag"`
	SuspiciousUA    bool     `json:"suspicious_ua"`
	UserAgents      []string `json:"user_agents"`
	SamplePaths     []string `json:"sample_paths"`
	FirstSeen       string   `json:"first_seen"`
	LastSeen        string   `json:"last_seen"`
	Reasons         []string `json:"reasons"`
	AlreadyBlocked  bool     `json:"already_blocked"`
}

// ScanResult is returned to the UI after a scan.
type ScanResult struct {
	FilesScanned   []string    `json:"files_scanned"`
	LinesParsed    int         `json:"lines_parsed"`
	RequestLines   int         `json:"request_lines"`
	UniqueIPs      int         `json:"unique_ips"`
	SkippedLAN     int         `json:"skipped_lan"`
	SkippedWhite   int         `json:"skipped_whitelisted"`
	SkippedBlocked int         `json:"skipped_already_blocked"`
	Candidates     []Candidate `json:"candidates"`
	ScannedAt      string      `json:"scanned_at"`
}

// HistoryEntry records one block/restart action LogGuard has taken, for audit.
type HistoryEntry struct {
	Time      time.Time `json:"time"`
	Action    string    `json:"action"` // "block" or "restart" or "block+restart"
	IPs       []string  `json:"ips,omitempty"`
	Note      string    `json:"note,omitempty"`
	Succeeded bool      `json:"succeeded"`
	Error     string    `json:"error,omitempty"`
}

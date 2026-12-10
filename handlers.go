package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, loadSettings())
}

func handlePostSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var s Settings
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.ScoreThreshold <= 0 {
		s.ScoreThreshold = defaultSettings().ScoreThreshold
	}
	if s.LiveMode != liveModeOff && s.LiveMode != liveModeMonitor && s.LiveMode != liveModeEnforce {
		s.LiveMode = liveModeMonitor
	}
	if s.BlocklistMode != liveModeOff && s.BlocklistMode != liveModeMonitor && s.BlocklistMode != liveModeEnforce {
		s.BlocklistMode = liveModeMonitor
	}
	if s.BlocklistRefreshMinutes <= 0 {
		s.BlocklistRefreshMinutes = defaultSettings().BlocklistRefreshMinutes
	} else if s.BlocklistRefreshMinutes < 360 {
		// Floors to 6h server-side too, matching abuseIPDBMinInterval, so a
		// too-low value saved straight via the API can't bypass the cap.
		s.BlocklistRefreshMinutes = 360
	}
	if s.FireholRefreshMinutes <= 0 {
		s.FireholRefreshMinutes = defaultSettings().FireholRefreshMinutes
	} else if s.FireholRefreshMinutes < 10 {
		// Floors to 10m server-side too, matching fireholMinInterval.
		s.FireholRefreshMinutes = 10
	}
	if s.RateLimitMode != liveModeOff && s.RateLimitMode != liveModeMonitor && s.RateLimitMode != liveModeEnforce {
		s.RateLimitMode = liveModeMonitor
	}
	if s.RateLimitPerMinute <= 0 {
		s.RateLimitPerMinute = defaultSettings().RateLimitPerMinute
	} else if s.RateLimitPerMinute < 10 {
		// A floor low enough to still be useful, high enough that no normal
		// browsing/app-sync pattern from one client to one host should hit it.
		s.RateLimitPerMinute = 10
	}
	if s.ExternalMode != liveModeOff && s.ExternalMode != liveModeMonitor && s.ExternalMode != liveModeEnforce {
		s.ExternalMode = liveModeMonitor
	}
	if err := saveSettings(s); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func handleListLogs(w http.ResponseWriter, r *http.Request) {
	s := loadSettings()
	files, err := listLogFiles(s.LogFolder)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

type scanRequest struct {
	Files []string `json:"files"`
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(req.Files) == 0 {
		writeErr(w, http.StatusBadRequest, errNoFiles)
		return
	}
	s := loadSettings()
	rule, err := loadAccessRule(s.AccessRuleFile)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	result, err := runScan(req.Files, s, rule)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

type blockRequest struct {
	IPs []struct {
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	} `json:"ips"`
	Restart bool `json:"restart"`
}

func handleBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req blockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(req.IPs) == 0 {
		writeErr(w, http.StatusBadRequest, errNoFiles)
		return
	}
	s := loadSettings()
	ipMap := make(map[string]string, len(req.IPs))
	ipList := make([]string, 0, len(req.IPs))
	for _, entry := range req.IPs {
		if entry.IP == "" {
			continue
		}
		ipMap[entry.IP] = entry.Comment
		ipList = append(ipList, entry.IP)
	}

	// Prefer Zoraxy's live API: takes effect instantly, on every host, with no
	// restart. Only fall back to editing the access-rule file directly (which
	// does need a restart to take effect) if the live call fails, e.g. because
	// this plugin hasn't been granted its API key yet.
	added := 0
	var liveErrs []string
	usedLiveAPI := true
	for ip, comment := range ipMap {
		if err := liveBlacklistAddIP(ip, comment); err != nil {
			liveErrs = append(liveErrs, ip+": "+err.Error())
			continue
		}
		added++
	}
	if len(liveErrs) == len(ipMap) {
		// every live call failed outright -- fall back to the file+restart path
		usedLiveAPI = false
		var err error
		added, err = addToBlacklist(s.AccessRuleFile, ipMap)
		hist := HistoryEntry{Time: time.Now(), Action: "block (file fallback)", IPs: ipList, Succeeded: err == nil}
		if err != nil {
			hist.Error = err.Error()
			appendHistory(hist)
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		appendHistory(hist)
	} else {
		hist := HistoryEntry{Time: time.Now(), Action: "block (live API)", IPs: ipList, Succeeded: len(liveErrs) == 0}
		if len(liveErrs) > 0 {
			hist.Error = strings.Join(liveErrs, "; ")
		}
		appendHistory(hist)
	}

	resp := map[string]interface{}{"added": added, "requested": len(ipList), "used_live_api": usedLiveAPI}
	if len(liveErrs) > 0 {
		resp["live_errors"] = liveErrs
	}

	if req.Restart {
		rerr := restartContainer(s.DockerSocket, s.ContainerName)
		rh := HistoryEntry{Time: time.Now(), Action: "restart", Succeeded: rerr == nil}
		if rerr != nil {
			rh.Error = rerr.Error()
			resp["restart_error"] = rerr.Error()
		} else {
			resp["restarted"] = true
		}
		appendHistory(rh)
	}

	writeJSON(w, http.StatusOK, resp)
}

func handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s := loadSettings()
	err := restartContainer(s.DockerSocket, s.ContainerName)
	hist := HistoryEntry{Time: time.Now(), Action: "restart", Succeeded: err == nil}
	if err != nil {
		hist.Error = err.Error()
		appendHistory(hist)
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	appendHistory(hist)
	writeJSON(w, http.StatusOK, map[string]bool{"restarted": true})
}

type ipLookupRequest struct {
	IPs []string `json:"ips"`
}

type ipLookupResult struct {
	IP      string `json:"ip"`
	Found   bool   `json:"found"`
	Comment string `json:"comment,omitempty"`
}

// handleBlacklistSearch looks up specific IPs against the live blacklist
// without ever sending the full list (tens of thousands of entries) to the
// browser: the full list is fetched once here, server-side, and only the
// requested IPs' results go back.
func handleBlacklistSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ipLookupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	live, err := liveBlacklistListIPs()
	if err != nil {
		fmt.Println("[logguard] blacklist-search: liveBlacklistListIPs failed:", err)
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	results := make([]ipLookupResult, 0, len(req.IPs))
	for _, ip := range req.IPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		comment, found := live[ip]
		results = append(results, ipLookupResult{IP: ip, Found: found, Comment: comment})
	}
	writeJSON(w, http.StatusOK, results)
}

func handleUnblock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ipLookupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	results := make([]map[string]interface{}, 0, len(req.IPs))
	for _, ip := range req.IPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		err := liveBlacklistRemoveIP(ip)
		hist := HistoryEntry{Time: time.Now(), Action: "unblock", IPs: []string{ip}, Succeeded: err == nil}
		entry := map[string]interface{}{"ip": ip, "succeeded": err == nil}
		if err != nil {
			hist.Error = err.Error()
			entry["error"] = err.Error()
		}
		appendHistory(hist)
		results = append(results, entry)
	}
	writeJSON(w, http.StatusOK, results)
}

// handleHistory serves history rows, most recent `limit` of them (0/absent =
// all of them, oldest first either way). An optional `prefix` query param
// (comma-separated, e.g. "live-,blocklist-,rate-,external-") restricts to
// actions starting with one of those strings, so a caller that only wants
// the live-activity feed doesn't have to pull the entire table across the
// wire to filter it client-side.
func handleHistory(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if limStr := r.URL.Query().Get("limit"); limStr != "" {
		if lim, err := strconv.Atoi(limStr); err == nil && lim > 0 {
			limit = lim
		}
	}
	var prefixes []string
	if p := r.URL.Query().Get("prefix"); p != "" {
		for _, part := range strings.Split(p, ",") {
			if part = strings.TrimSpace(part); part != "" {
				prefixes = append(prefixes, part)
			}
		}
	}
	writeJSON(w, http.StatusOK, loadHistoryFiltered(limit, prefixes))
}

// handleStats answers the dashboard's Statistics panel: a total and a
// per-engine breakdown of successful edge blocks, optionally restricted to
// the last 24h/7d/14d via ?range=. Computed as a SQL aggregate (db.go) so
// this doesn't require shipping the whole history table to the browser just
// to count it there.
func handleStats(w http.ResponseWriter, r *http.Request) {
	var start time.Time
	switch r.URL.Query().Get("range") {
	case "24h":
		start = time.Now().Add(-24 * time.Hour)
	case "7d":
		start = time.Now().Add(-7 * 24 * time.Hour)
	case "14d":
		start = time.Now().Add(-14 * 24 * time.Hour)
	}
	total, byAction := historyStats(start)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total":            total,
		"live_block":       byAction["live-block"],
		"blocklist_block":  byAction["blocklist-block"],
		"rate_limit_block": byAction["rate-block"],
		"external_block":   byAction["external-block"],
	})
}

// handleHistoryDownload serves the complete on-disk history as a plain-text
// log, one line per entry, readable directly in a tool like macOS Console
// rather than as a JSON blob. Zoraxy loads every plugin's UI in an iframe
// sandboxed as
// `allow-scripts allow-same-origin` only -- no allow-downloads, no
// allow-popups -- so this is still fetched via AJAX and shown in-page rather
// than relied on to trigger a browser download by itself; the
// Content-Disposition header below only takes effect if this URL is opened
// directly (outside that sandboxed iframe), e.g. in its own browser tab.
func handleHistoryDownload(w http.ResponseWriter, r *http.Request) {
	h := loadHistory()
	var sb strings.Builder
	for _, e := range h {
		status := "ok"
		if !e.Succeeded {
			status = "failed"
			if e.Error != "" {
				status = "failed: " + e.Error
			}
		}
		fmt.Fprintf(&sb, "%s [%s] ip=%s status=%s",
			e.Time.UTC().Format("2006-01-02T15:04:05Z"), e.Action, strings.Join(e.IPs, ","), status)
		if e.Note != "" {
			fmt.Fprintf(&sb, " note=%q", e.Note)
		}
		sb.WriteString("\n")
	}
	filename := "logguard-" + time.Now().UTC().Format("2006-01-02") + ".log"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sb.String()))
}

// handleBlocklistStatus reports the Public Blocklist engine's current state
// for the UI's status line -- never the IPs themselves, just counts and
// freshness per source, same "don't ship the whole list to the browser"
// principle as the Zoraxy blacklist endpoints above. The engine is one
// off/monitor/enforce switch over multiple independent sources (AbuseIPDB,
// FireHOL), each reported separately since one can be stale or erroring
// without affecting the other.
//
// For AbuseIPDB specifically, it also reports how much of the cached list is
// already covered by Zoraxy's own blacklist (caught by the rule engine or a
// manual block) vs. genuinely new coverage -- the signal for judging whether
// this source is pulling its weight before trusting it to enforce, rather
// than just duplicating what the rule engine already does.
func handleBlocklistStatus(w http.ResponseWriter, r *http.Request) {
	var live map[string]string
	liveErr := error(nil)

	abCount, abFetchedAt, abLastAttempt, abLastErr := globalBlocklist.snapshot()
	abResp := map[string]interface{}{"count": abCount}
	if !abFetchedAt.IsZero() {
		abResp["fetched_at"] = abFetchedAt
	}
	if !abLastAttempt.IsZero() {
		abResp["last_attempt"] = abLastAttempt
	}
	if abLastErr != "" {
		abResp["last_error"] = abLastErr
	}
	if abCount > 0 {
		if live == nil && liveErr == nil {
			live, liveErr = liveBlacklistListIPs()
		}
		if liveErr == nil {
			overlap := 0
			for _, ip := range globalBlocklist.ipsCopy() {
				if _, ok := live[ip]; ok {
					overlap++
				}
			}
			abResp["already_blacklisted"] = overlap
			abResp["net_new"] = abCount - overlap
		}
	}

	fhCount, fhFetchedAt, fhLastAttempt, fhLastErr := fireholCache.snapshot()
	fhResp := map[string]interface{}{"subnets": fhCount}
	if !fhFetchedAt.IsZero() {
		fhResp["fetched_at"] = fhFetchedAt
	}
	if !fhLastAttempt.IsZero() {
		fhResp["last_attempt"] = fhLastAttempt
	}
	if fhLastErr != "" {
		fhResp["last_error"] = fhLastErr
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"abuseipdb": abResp,
		"firehol":   fhResp,
	})
}

func handleBlacklistCount(w http.ResponseWriter, r *http.Request) {
	if live, err := liveBlacklistListIPs(); err == nil {
		s := loadSettings()
		whitelisted := 0
		if rule, err := loadAccessRule(s.AccessRuleFile); err == nil {
			whitelisted = len(rule.WhiteListIP)
		}
		writeJSON(w, http.StatusOK, map[string]int{
			"blacklisted_ips": len(live),
			"whitelisted_ips": whitelisted,
		})
		return
	}

	s := loadSettings()
	rule, err := loadAccessRule(s.AccessRuleFile)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{
		"blacklisted_ips": len(rule.BlackListIP),
		"whitelisted_ips": len(rule.WhiteListIP),
	})
}

type reportRequest struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

// handleReport accepts externally-detected bad-actor IPs -- e.g. from a
// script elsewhere on the network that greps other hosts' own application
// logs for brute-force auth failures, traffic Zoraxy's own access log never
// sees since it never leaves the reverse-proxy layer. Requires a shared
// secret (external_token in settings) in the X-LogGuard-Token header, since
// without one anyone who can reach this port could poison the blacklist.
// Gated by its own off/monitor/enforce switch (external_mode), independent
// of every other engine here, following the same monitor-before-enforce
// discipline used for all of them.
func handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s := loadSettings()
	if s.ExternalMode != liveModeMonitor && s.ExternalMode != liveModeEnforce {
		writeErr(w, http.StatusForbidden, errExternalDisabled)
		return
	}
	if s.ExternalToken == "" || r.Header.Get("X-LogGuard-Token") != s.ExternalToken {
		writeErr(w, http.StatusUnauthorized, errBadToken)
		return
	}

	var req reportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	ip := strings.TrimSpace(req.IP)
	if ip == "" {
		writeErr(w, http.StatusBadRequest, errNoIP)
		return
	}
	if isLANOrReserved(ip) || matchesIPStrings(ip, s.ExcludeIPs) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "skipped (LAN/excluded)"})
		return
	}

	reason := req.Reason
	if reason == "" {
		reason = "externally reported"
	}
	source := req.Source
	if source == "" {
		source = "external"
	}
	note := reason + " (source: " + source + ")"

	if s.ExternalMode == liveModeMonitor {
		appendHistory(HistoryEntry{Time: time.Now(), Action: "external-detect", IPs: []string{ip}, Note: note, Succeeded: true})
		writeJSON(w, http.StatusOK, map[string]string{"status": "logged (monitor mode)"})
		return
	}

	comment := "LogGuard external-block: " + note + " @ " + time.Now().UTC().Format(time.RFC3339)
	err := liveBlacklistAddIP(ip, comment)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	appendHistory(HistoryEntry{Time: time.Now(), Action: "external-block", IPs: []string{ip}, Note: note, Succeeded: err == nil, Error: errStr})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "blocked"})
}

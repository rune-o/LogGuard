package main

import (
	"encoding/json"
	"fmt"
	"net/http"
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
		// Floors to 6h server-side too, matching blocklistMinInterval, so a
		// too-low value saved straight via the API can't bypass the cap.
		s.BlocklistRefreshMinutes = 360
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

func handleHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, loadHistory())
}

// handleBlocklistStatus reports the public-blocklist cache's current state
// for the UI's status line -- never the IPs themselves, just the count and
// freshness, same "don't ship the whole list to the browser" principle as
// the Zoraxy blacklist endpoints above.
//
// It also reports how much of the cached AbuseIPDB list is already covered
// by Zoraxy's own blacklist (i.e. already caught by the rule engine or a
// manual block) vs. genuinely new coverage -- the useful signal for judging
// whether this second engine is pulling its weight before trusting it to
// enforce, rather than just duplicating what the rule engine already does.
func handleBlocklistStatus(w http.ResponseWriter, r *http.Request) {
	count, fetchedAt, lastAttempt, lastErr := globalBlocklist.snapshot()
	resp := map[string]interface{}{"count": count}
	if !fetchedAt.IsZero() {
		resp["fetched_at"] = fetchedAt
	}
	if !lastAttempt.IsZero() {
		resp["last_attempt"] = lastAttempt
	}
	if lastErr != "" {
		resp["last_error"] = lastErr
	}

	if count > 0 {
		if live, err := liveBlacklistListIPs(); err == nil {
			overlap := 0
			for _, ip := range globalBlocklist.ipsCopy() {
				if _, ok := live[ip]; ok {
					overlap++
				}
			}
			resp["already_blacklisted"] = overlap
			resp["net_new"] = count - overlap
		}
	}

	writeJSON(w, http.StatusOK, resp)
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

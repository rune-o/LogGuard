package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	plugin "pm.rune.zoraxy/logguard/mod/zoraxy_plugin"
)

const (
	DYNAMIC_SNIFF   = "/d_sniff"
	DYNAMIC_INGRESS = "/d_capture"
	liveBlockStatus = http.StatusForbidden
)

type pendingMatch struct {
	ClientIP        string
	RuleReason      string // non-empty if the curated rule engine triggered this block
	BlocklistReason string // non-empty if the public-blocklist engine triggered this block
	RateReason      string // non-empty if the request-rate flood detector triggered this block
	At              time.Time
}

var (
	pendingMu  sync.Mutex
	pendingMap = make(map[string]pendingMatch)
)

func rememberPending(requestUUID string, m pendingMatch) {
	pendingMu.Lock()
	pendingMap[requestUUID] = m
	pendingMu.Unlock()
}

func takePending(requestUUID string) (pendingMatch, bool) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	m, ok := pendingMap[requestUUID]
	if ok {
		delete(pendingMap, requestUUID)
	}
	return m, ok
}

// startPendingCleanup periodically discards pending sniff decisions that were
// never followed by an ingress call (should not normally happen, but this
// bounds the map's size if it ever does).
func startPendingCleanup() {
	go func() {
		for {
			time.Sleep(30 * time.Second)
			cutoff := time.Now().Add(-60 * time.Second)
			pendingMu.Lock()
			for k, v := range pendingMap {
				if v.At.Before(cutoff) {
					delete(pendingMap, k)
				}
			}
			pendingMu.Unlock()
		}
	}()
}

// evaluateLiveRequest reuses the same rule set the batch log scanner uses, so
// the two layers (real-time edge blocking and retrospective log review) never
// disagree about what counts as "bad."
func evaluateLiveRequest(path, query, ua string, extraBadPaths []string) (bool, string) {
	if ok, pat := matchBadPath(path, extraBadPaths); ok {
		return true, "exploit-path probe (" + pat + ")"
	}
	if matchInjection(path + "?" + query) {
		return true, "injection/traversal pattern in request"
	}
	if matchSuspiciousUA(ua) {
		return true, "known scanning/exploit tool user-agent"
	}
	return false, ""
}

func splitRequestURI(uri string) (path, query string) {
	if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		return uri[:idx], uri[idx+1:]
	}
	return uri, ""
}

func sniffHandler(dsfr *plugin.DynamicSniffForwardRequest) plugin.SniffResult {
	settings := loadSettings()
	if settings.Debug {
		fmt.Printf("[logguard] sniff: host=%s uri=%s client=%s live=%s blocklist=%s\n",
			dsfr.Hostname, dsfr.RequestURI, dsfr.ClientIP, settings.LiveMode, settings.BlocklistMode)
	}

	ruleOn := settings.LiveMode == liveModeMonitor || settings.LiveMode == liveModeEnforce
	blocklistOn := settings.BlocklistMode == liveModeMonitor || settings.BlocklistMode == liveModeEnforce
	rateOn := settings.RateLimitMode == liveModeMonitor || settings.RateLimitMode == liveModeEnforce
	if !ruleOn && !blocklistOn && !rateOn {
		return plugin.SniffResultSkip
	}

	clientIP := dsfr.ClientIP
	if clientIP == "" {
		clientIP = dsfr.RemoteAddr
	}
	if isLANOrReserved(clientIP) || matchesIPStrings(clientIP, settings.ExcludeIPs) {
		return plugin.SniffResultSkip
	}

	path, query := splitRequestURI(dsfr.RequestURI)
	ua := ""
	if uas, ok := dsfr.Header["User-Agent"]; ok && len(uas) > 0 {
		ua = uas[0]
	}

	// The three engines are fully independent: each has its own mode and can
	// monitor-log or enforce-block without the others being involved at all.
	var ruleBlockReason, blocklistBlockReason, rateBlockReason string

	if ruleOn {
		if matched, reason := evaluateLiveRequest(path, query, ua, settings.CustomBadPaths); matched {
			if settings.LiveMode == liveModeEnforce {
				ruleBlockReason = reason
			} else {
				appendHistory(HistoryEntry{
					Time: time.Now(), Action: "live-detect", IPs: []string{clientIP},
					Note: reason + " on " + dsfr.Hostname + path, Succeeded: true,
				})
			}
		}
	}

	if blocklistOn {
		if reason, found := publicBlocklistLookup(clientIP); found {
			if settings.BlocklistMode == liveModeEnforce {
				blocklistBlockReason = reason
			} else {
				appendHistory(HistoryEntry{
					Time: time.Now(), Action: "blocklist-detect", IPs: []string{clientIP},
					Note: reason + " on " + dsfr.Hostname + path, Succeeded: true,
				})
			}
		}
	}

	if rateOn {
		key := clientIP + "|" + dsfr.Hostname
		if checkRate(key, settings.RateLimitPerMinute) {
			reason := "request flood (>" + strconv.Itoa(settings.RateLimitPerMinute) + " req/min to " + dsfr.Hostname + ")"
			if settings.RateLimitMode == liveModeEnforce {
				rateBlockReason = reason
			} else {
				appendHistory(HistoryEntry{
					Time: time.Now(), Action: "rate-detect", IPs: []string{clientIP}, Note: reason, Succeeded: true,
				})
			}
		}
	}

	if ruleBlockReason == "" && blocklistBlockReason == "" && rateBlockReason == "" {
		return plugin.SniffResultSkip
	}

	// enforce mode (any engine, or several at once): capture this request so
	// the ingress handler can block it before it ever reaches the real origin.
	rememberPending(dsfr.GetRequestUUID(), pendingMatch{
		ClientIP: clientIP, RuleReason: ruleBlockReason, BlocklistReason: blocklistBlockReason,
		RateReason: rateBlockReason, At: time.Now(),
	})
	return plugin.SniffResultAccept
}

func captureIngressHandler(w http.ResponseWriter, r *http.Request) {
	requestUUID := r.Header.Get("X-Zoraxy-RequestID")
	match, found := takePending(requestUUID)

	w.WriteHeader(liveBlockStatus)
	fmt.Fprintf(w, "Blocked by Log Guard\n")

	if !found {
		appendHistory(HistoryEntry{
			Time: time.Now(), Action: "live-block", Succeeded: false,
			Error: "capture ingress called with no matching pending sniff decision (request UUID " + requestUUID + ")",
		})
		return
	}

	go func(ip, ruleReason, blocklistReason, rateReason string) {
		var reasons []string
		if ruleReason != "" {
			reasons = append(reasons, ruleReason)
		}
		if blocklistReason != "" {
			reasons = append(reasons, blocklistReason)
		}
		if rateReason != "" {
			reasons = append(reasons, rateReason)
		}
		comment := "LogGuard live-block: " + strings.Join(reasons, "; ") + " @ " + time.Now().UTC().Format(time.RFC3339)
		err := liveBlacklistAddIP(ip, comment)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		if ruleReason != "" {
			appendHistory(HistoryEntry{Time: time.Now(), Action: "live-block", IPs: []string{ip}, Note: ruleReason, Succeeded: err == nil, Error: errStr})
		}
		if blocklistReason != "" {
			appendHistory(HistoryEntry{Time: time.Now(), Action: "blocklist-block", IPs: []string{ip}, Note: blocklistReason, Succeeded: err == nil, Error: errStr})
		}
		if rateReason != "" {
			appendHistory(HistoryEntry{Time: time.Now(), Action: "rate-block", IPs: []string{ip}, Note: rateReason, Succeeded: err == nil, Error: errStr})
		}
	}(match.ClientIP, match.RuleReason, match.BlocklistReason, match.RateReason)
}

func registerCaptureHandlers() {
	pathRouter := plugin.NewPathRouter()
	pathRouter.RegisterDynamicSniffHandler(DYNAMIC_SNIFF, http.DefaultServeMux, sniffHandler)
	pathRouter.RegisterDynamicCaptureHandle(DYNAMIC_INGRESS, http.DefaultServeMux, captureIngressHandler)
	startPendingCleanup()
}

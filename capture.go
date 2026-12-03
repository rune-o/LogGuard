package main

import (
	"fmt"
	"net/http"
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
	ClientIP string
	Reason   string
	At       time.Time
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
		fmt.Printf("[logguard] sniff: host=%s uri=%s client=%s mode=%s\n", dsfr.Hostname, dsfr.RequestURI, dsfr.ClientIP, settings.LiveMode)
	}
	if settings.LiveMode == "" || settings.LiveMode == liveModeOff {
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

	matched, reason := evaluateLiveRequest(path, query, ua, settings.CustomBadPaths)
	if !matched {
		return plugin.SniffResultSkip
	}

	if settings.LiveMode == liveModeMonitor {
		appendHistory(HistoryEntry{
			Time: time.Now(), Action: "live-detect", IPs: []string{clientIP},
			Note: reason + " on " + dsfr.Hostname + path, Succeeded: true,
		})
		return plugin.SniffResultSkip
	}

	// enforce mode: capture this request so the ingress handler can block it
	// before it ever reaches the real origin server.
	rememberPending(dsfr.GetRequestUUID(), pendingMatch{ClientIP: clientIP, Reason: reason, At: time.Now()})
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

	go func(ip, reason string) {
		comment := "LogGuard live-block: " + reason + " @ " + time.Now().UTC().Format(time.RFC3339)
		err := liveBlacklistAddIP(ip, comment)
		hist := HistoryEntry{Time: time.Now(), Action: "live-block", IPs: []string{ip}, Note: reason, Succeeded: err == nil}
		if err != nil {
			hist.Error = err.Error()
		}
		appendHistory(hist)
	}(match.ClientIP, match.Reason)
}

func registerCaptureHandlers() {
	pathRouter := plugin.NewPathRouter()
	pathRouter.RegisterDynamicSniffHandler(DYNAMIC_SNIFF, http.DefaultServeMux, sniffHandler)
	pathRouter.RegisterDynamicCaptureHandle(DYNAMIC_INGRESS, http.DefaultServeMux, captureIngressHandler)
	startPendingCleanup()
}

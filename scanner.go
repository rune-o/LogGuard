package main

import (
	"fmt"
	"sort"
	"time"
)

// Scoring weights. Kept as named constants so the reasoning is legible in one place.
const (
	wExploitPatternFirst = 8  // first hit of a distinct exploit-probe pattern
	wExploitPatternExtra = 2  // each additional hit of an already-seen pattern (diminishing)
	wExploitPatternCap   = 40 // cap on total exploit-probe contribution
	wInjectionHit        = 15
	wInjectionCap        = 45
	wExploitBlockedTag   = 5
	wExploitBlockedCap   = 25
	wSuspiciousUA        = 25
	wWeakUA              = 5
	w404VolumeDivisor    = 5  // score += (count404-404Floor)/divisor
	w404Floor            = 15 // need at least this many 404s before scoring kicks in
	w404Cap              = 40
	// Deliberately no score contribution from raw request *volume* alone: testing
	// against a real month of traffic found this flagged a legitimate uptime
	// monitor (Uptime-Kuma) purely for polling "/" every minute. Total request
	// count is still surfaced to the reviewer, just not scored.
)

type ipStats struct {
	total           int
	status404       int
	exploitHits     int
	exploitPatterns map[string]int
	injectionHits   int
	exploitBlocked  int
	suspiciousUA    bool
	weakUA          bool
	userAgents      map[string]bool
	samplePaths     []string
	firstSeen       string
	lastSeen        string
}

func newIPStats() *ipStats {
	return &ipStats{
		exploitPatterns: make(map[string]int),
		userAgents:      make(map[string]bool),
	}
}

func (s *ipStats) addSample(path string) {
	if len(s.samplePaths) < 6 {
		for _, p := range s.samplePaths {
			if p == path {
				return
			}
		}
		s.samplePaths = append(s.samplePaths, path)
	}
}

func (s *ipStats) touchTime(t string) {
	if s.firstSeen == "" || t < s.firstSeen {
		s.firstSeen = t
	}
	if s.lastSeen == "" || t > s.lastSeen {
		s.lastSeen = t
	}
}

func computeScore(s *ipStats) (int, []string) {
	score := 0
	var reasons []string

	if len(s.exploitPatterns) > 0 {
		contrib := 0
		for _, hits := range s.exploitPatterns {
			contrib += wExploitPatternFirst
			if hits > 1 {
				contrib += (hits - 1) * wExploitPatternExtra
			}
		}
		if contrib > wExploitPatternCap {
			contrib = wExploitPatternCap
		}
		score += contrib
		reasons = append(reasons, fmt.Sprintf("probed %d known exploit path(s) (%d hits)", len(s.exploitPatterns), s.exploitHits))
	}

	if s.injectionHits > 0 {
		contrib := s.injectionHits * wInjectionHit
		if contrib > wInjectionCap {
			contrib = wInjectionCap
		}
		score += contrib
		reasons = append(reasons, fmt.Sprintf("%d request(s) with injection/traversal patterns", s.injectionHits))
	}

	if s.exploitBlocked > 0 {
		contrib := s.exploitBlocked * wExploitBlockedTag
		if contrib > wExploitBlockedCap {
			contrib = wExploitBlockedCap
		}
		score += contrib
		reasons = append(reasons, fmt.Sprintf("flagged %d time(s) by Zoraxy's own exploit-blocked router", s.exploitBlocked))
	}

	if s.suspiciousUA {
		score += wSuspiciousUA
		reasons = append(reasons, "user-agent matches a known scanning/exploit tool")
	} else if s.weakUA {
		score += wWeakUA
		reasons = append(reasons, "user-agent is a generic scripting client")
	}

	if s.status404 > w404Floor {
		contrib := (s.status404 - w404Floor) / w404VolumeDivisor
		if contrib > w404Cap {
			contrib = w404Cap
		}
		score += contrib
		reasons = append(reasons, fmt.Sprintf("%d not-found (404) responses", s.status404))
	}

	return score, reasons
}

func runScan(files []string, settings Settings, rule AccessRule) (ScanResult, error) {
	result := ScanResult{ScannedAt: time.Now().UTC().Format(time.RFC3339)}
	byIP := make(map[string]*ipStats)

	for _, path := range files {
		lines, err := forEachLine(path, func(line string) {
			result.LinesParsed++
			entry, ok := parseLine(line)
			if !ok {
				return
			}
			result.RequestLines++
			ip := entry.ClientIP

			if isLANOrReserved(ip) {
				result.SkippedLAN++
				return
			}
			if matchesIPStrings(ip, settings.ExcludeIPs) {
				return
			}
			if matchesIPList(ip, rule.WhiteListIP) {
				result.SkippedWhite++
				return
			}
			if matchBenignUA(entry.UserAgent) {
				return
			}

			st, exists := byIP[ip]
			if !exists {
				st = newIPStats()
				byIP[ip] = st
			}
			st.total++
			st.touchTime(entry.Time)
			if entry.Status == 404 {
				st.status404++
			}
			if entry.RouterTag == "exploit-blocked" {
				st.exploitBlocked++
			}
			if ok, pat := matchBadPath(entry.Path, settings.CustomBadPaths); ok {
				st.exploitHits++
				st.exploitPatterns[pat]++
				st.addSample(entry.Path)
			}
			if matchInjection(entry.Path + "?" + entry.RawQuery) {
				st.injectionHits++
				st.addSample(entry.Path)
			}
			if entry.UserAgent != "" {
				st.userAgents[entry.UserAgent] = true
				if matchSuspiciousUA(entry.UserAgent) {
					st.suspiciousUA = true
				} else if matchWeakUA(entry.UserAgent) {
					st.weakUA = true
				}
			}
		})
		result.FilesScanned = append(result.FilesScanned, path)
		if err != nil {
			return result, fmt.Errorf("reading %s: %w", path, err)
		}
		_ = lines
	}

	result.UniqueIPs = len(byIP)

	for ip, st := range byIP {
		if _, blocked := rule.BlackListIP[ip]; blocked {
			result.SkippedBlocked++
			continue
		}
		score, reasons := computeScore(st)
		if score < settings.ScoreThreshold {
			continue
		}
		patterns := make([]string, 0, len(st.exploitPatterns))
		for p := range st.exploitPatterns {
			patterns = append(patterns, p)
		}
		sort.Strings(patterns)
		uas := make([]string, 0, len(st.userAgents))
		for ua := range st.userAgents {
			uas = append(uas, ua)
			if len(uas) >= 3 {
				break
			}
		}
		result.Candidates = append(result.Candidates, Candidate{
			IP:              ip,
			Score:           score,
			TotalRequests:   st.total,
			Status404:       st.status404,
			ExploitHits:     st.exploitHits,
			ExploitPatterns: patterns,
			InjectionHits:   st.injectionHits,
			ExploitBlocked:  st.exploitBlocked,
			SuspiciousUA:    st.suspiciousUA,
			UserAgents:      uas,
			SamplePaths:     st.samplePaths,
			FirstSeen:       st.firstSeen,
			LastSeen:        st.lastSeen,
			Reasons:         reasons,
		})
	}

	sort.Slice(result.Candidates, func(i, j int) bool {
		return result.Candidates[i].Score > result.Candidates[j].Score
	})
	if len(result.Candidates) > 500 {
		result.Candidates = result.Candidates[:500]
	}

	return result, nil
}

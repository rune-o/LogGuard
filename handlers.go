package main

import (
	"encoding/json"
	"net/http"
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

	added, err := addToBlacklist(s.AccessRuleFile, ipMap)
	hist := HistoryEntry{Time: time.Now(), Action: "block", IPs: ipList, Succeeded: err == nil}
	if err != nil {
		hist.Error = err.Error()
		appendHistory(hist)
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	appendHistory(hist)

	resp := map[string]interface{}{"added": added, "requested": len(ipList)}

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

func handleHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, loadHistory())
}

func handleBlacklistCount(w http.ResponseWriter, r *http.Request) {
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

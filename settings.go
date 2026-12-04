package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// dataDir returns the directory the running binary lives in, which is where
// LogGuard keeps its own settings.json and history.json. Using the binary's
// own directory (rather than the process cwd, which Zoraxy does not document)
// keeps this stable regardless of how the plugin is launched.
func dataDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		resolved = exe
	}
	return filepath.Dir(resolved)
}

var (
	settingsMu sync.Mutex
	historyMu  sync.Mutex
)

func settingsPath() string { return filepath.Join(dataDir(), "logguard-settings.json") }
func historyPath() string  { return filepath.Join(dataDir(), "logguard-history.json") }

func loadSettings() Settings {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	s := defaultSettings()
	data, err := os.ReadFile(settingsPath())
	if err != nil {
		return s
	}
	var loaded Settings
	if err := json.Unmarshal(data, &loaded); err != nil {
		return s
	}
	if loaded.LogFolder != "" {
		s.LogFolder = loaded.LogFolder
	}
	if loaded.AccessRuleFile != "" {
		s.AccessRuleFile = loaded.AccessRuleFile
	}
	if loaded.DockerSocket != "" {
		s.DockerSocket = loaded.DockerSocket
	}
	if loaded.ContainerName != "" {
		s.ContainerName = loaded.ContainerName
	}
	if loaded.ScoreThreshold > 0 {
		s.ScoreThreshold = loaded.ScoreThreshold
	}
	s.CustomBadPaths = loaded.CustomBadPaths
	s.ExcludeIPs = loaded.ExcludeIPs
	if loaded.LiveMode == liveModeOff || loaded.LiveMode == liveModeMonitor || loaded.LiveMode == liveModeEnforce {
		s.LiveMode = loaded.LiveMode
	}
	if loaded.BlocklistMode == liveModeOff || loaded.BlocklistMode == liveModeMonitor || loaded.BlocklistMode == liveModeEnforce {
		s.BlocklistMode = loaded.BlocklistMode
	}
	if loaded.AbuseIPDBKey != "" {
		s.AbuseIPDBKey = loaded.AbuseIPDBKey
	}
	if loaded.BlocklistRefreshMinutes > 0 {
		s.BlocklistRefreshMinutes = loaded.BlocklistRefreshMinutes
	}
	if loaded.FireholRefreshMinutes > 0 {
		s.FireholRefreshMinutes = loaded.FireholRefreshMinutes
	}
	s.Debug = loaded.Debug
	return s
}

func saveSettings(s Settings) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath(), data, 0644)
}

func loadHistory() []HistoryEntry {
	historyMu.Lock()
	defer historyMu.Unlock()
	data, err := os.ReadFile(historyPath())
	if err != nil {
		return []HistoryEntry{}
	}
	var h []HistoryEntry
	if err := json.Unmarshal(data, &h); err != nil {
		return []HistoryEntry{}
	}
	return h
}

func appendHistory(entry HistoryEntry) {
	historyMu.Lock()
	defer historyMu.Unlock()
	data, err := os.ReadFile(historyPath())
	var h []HistoryEntry
	if err == nil {
		_ = json.Unmarshal(data, &h)
	}
	h = append(h, entry)
	// Live-mode blocks/detections share this same history with manual actions
	// (block, unblock, restart), so once live protection is enabled across many
	// hosts a small cap would let live events crowd out the manual audit trail
	// within minutes. 2000 keeps a meaningful amount of both.
	if len(h) > 2000 {
		h = h[len(h)-2000:]
	}
	out, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(historyPath(), out, 0644)
}

// listLogFiles scans folder for Zoraxy log files (.log and .log.gz).
func listLogFiles(folder string) ([]LogFile, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var files []LogFile
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		if !strings.Contains(lower, ".log") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, LogFile{
			Name:    name,
			Path:    filepath.Join(folder, name),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Format("2006-01-02 15:04:05"),
			Gzip:    strings.HasSuffix(lower, ".gz"),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime > files[j].ModTime })
	return files, nil
}

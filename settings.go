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

var settingsMu sync.Mutex

func settingsPath() string { return filepath.Join(dataDir(), "logguard-settings.json") }

// historyPath is the old flat-file history store, superseded by the SQLite
// database in db.go. Kept only as the source path for the one-time
// migration on first startup after upgrading past that change.
func historyPath() string { return filepath.Join(dataDir(), "logguard-history.json") }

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
	if loaded.RestartMethod == restartMethodDocker || loaded.RestartMethod == restartMethodCommand || loaded.RestartMethod == restartMethodNone {
		s.RestartMethod = loaded.RestartMethod
	}
	if loaded.DockerSocket != "" {
		s.DockerSocket = loaded.DockerSocket
	}
	if loaded.ContainerName != "" {
		s.ContainerName = loaded.ContainerName
	}
	s.RestartCommand = loaded.RestartCommand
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
	if loaded.RateLimitMode == liveModeOff || loaded.RateLimitMode == liveModeMonitor || loaded.RateLimitMode == liveModeEnforce {
		s.RateLimitMode = loaded.RateLimitMode
	}
	if loaded.RateLimitPerMinute > 0 {
		s.RateLimitPerMinute = loaded.RateLimitPerMinute
	}
	if loaded.ExternalMode == liveModeOff || loaded.ExternalMode == liveModeMonitor || loaded.ExternalMode == liveModeEnforce {
		s.ExternalMode = loaded.ExternalMode
	}
	if loaded.ExternalToken != "" {
		s.ExternalToken = loaded.ExternalToken
	}
	s.Debug = loaded.Debug
	if loaded.HistoryRetentionDays > 0 {
		s.HistoryRetentionDays = loaded.HistoryRetentionDays
	}
	s.HistoryKeepForever = loaded.HistoryKeepForever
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

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func loadAccessRule(path string) (AccessRule, error) {
	var rule AccessRule
	data, err := os.ReadFile(path)
	if err != nil {
		return rule, err
	}
	if err := json.Unmarshal(data, &rule); err != nil {
		return rule, fmt.Errorf("parsing %s: %w", path, err)
	}
	if rule.BlackListIP == nil {
		rule.BlackListIP = make(map[string]string)
	}
	if rule.WhiteListIP == nil {
		rule.WhiteListIP = make(map[string]string)
	}
	return rule, nil
}

// saveAccessRule writes rule back to path atomically (write temp file, then
// rename over the original), after first copying the existing file to a
// timestamped .bak file alongside it.
func saveAccessRule(path string, rule AccessRule) error {
	if _, err := os.Stat(path); err == nil {
		backupPath := fmt.Sprintf("%s.bak-%d", path, time.Now().Unix())
		orig, err := os.ReadFile(path)
		if err == nil {
			_ = os.WriteFile(backupPath, orig, 0644)
		}
	}

	data, err := json.MarshalIndent(rule, "", " ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".logguard-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// addToBlacklist loads the access rule file, merges in the given IPs (with a
// LogGuard comment per entry), and saves it back. Returns how many were newly
// added (IPs already present are left untouched).
func addToBlacklist(path string, ips map[string]string) (int, error) {
	rule, err := loadAccessRule(path)
	if err != nil {
		return 0, err
	}
	added := 0
	for ip, comment := range ips {
		if _, exists := rule.BlackListIP[ip]; exists {
			continue
		}
		rule.BlackListIP[ip] = comment
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := saveAccessRule(path, rule); err != nil {
		return 0, err
	}
	return added, nil
}

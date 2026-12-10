package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// History moved from a flat logguard-history.json file (capped at 2000
// entries, fully re-read and re-written on every single append) to SQLite:
// unlimited retention, indexed range/aggregate queries for the dashboard's
// stats panel, and O(1) appends instead of O(n).

var (
	db   *sql.DB
	dbMu sync.Mutex // serializes writes; modernc.org/sqlite is single-writer anyway, but this also makes append+prune atomic with each other
)

func dbPath() string { return filepath.Join(dataDir(), "logguard-history.db") }

// openHistoryDB opens (creating if needed) the SQLite history database and,
// the first time it's created, migrates any existing logguard-history.json
// into it.
func openHistoryDB() error {
	firstRun := false
	if _, err := os.Stat(dbPath()); err != nil {
		firstRun = true
	}

	var err error
	db, err = sql.Open("sqlite", dbPath()+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return err
	}
	// One connection: avoids SQLITE_BUSY from this process's own concurrent
	// handlers entirely, rather than just reducing it via WAL+busy_timeout.
	// History writes are small and infrequent enough that serializing them
	// through one connection is not a bottleneck.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS history (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		time      TEXT NOT NULL,
		action    TEXT NOT NULL,
		ips       TEXT NOT NULL DEFAULT '',
		note      TEXT NOT NULL DEFAULT '',
		succeeded INTEGER NOT NULL,
		error     TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_history_time ON history(time)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_history_action ON history(action)`); err != nil {
		return err
	}

	if firstRun {
		migrateJSONHistory()
	}
	return nil
}

func closeHistoryDB() {
	if db != nil {
		_ = db.Close()
	}
}

// migrateJSONHistory does a one-time import of the old logguard-history.json
// (capped at 2000 entries) into the new database. Only called when the
// database file didn't already exist. The old file is renamed, not deleted,
// so it stays on disk as a safety net but is never read again.
func migrateJSONHistory() {
	oldPath := historyPath()
	data, err := os.ReadFile(oldPath)
	if err != nil {
		return // nothing to migrate
	}
	var entries []HistoryEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		fmt.Println("Log Guard: could not parse old history.json during migration:", err)
		return
	}

	tx, err := db.Begin()
	if err != nil {
		fmt.Println("Log Guard: history migration failed to start transaction:", err)
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO history (time, action, ips, note, succeeded, error) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		fmt.Println("Log Guard: history migration failed to prepare insert:", err)
		return
	}
	for _, e := range entries {
		ipsJSON, _ := json.Marshal(e.IPs)
		if _, err := stmt.Exec(e.Time.UTC().Format(time.RFC3339Nano), e.Action, string(ipsJSON), e.Note, boolToInt(e.Succeeded), e.Error); err != nil {
			fmt.Println("Log Guard: history migration failed to insert a row:", err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		fmt.Println("Log Guard: history migration failed to commit:", err)
		return
	}
	_ = os.Rename(oldPath, oldPath+".migrated")
	fmt.Printf("Log Guard: migrated %d history entries from JSON into SQLite\n", len(entries))
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func scanHistoryRow(rows *sql.Rows) (HistoryEntry, error) {
	var timeStr, action, ipsJSON, note, errStr string
	var succeeded int
	if err := rows.Scan(&timeStr, &action, &ipsJSON, &note, &succeeded, &errStr); err != nil {
		return HistoryEntry{}, err
	}
	var ips []string
	_ = json.Unmarshal([]byte(ipsJSON), &ips)
	t, _ := time.Parse(time.RFC3339Nano, timeStr)
	return HistoryEntry{Time: t, Action: action, IPs: ips, Note: note, Succeeded: succeeded != 0, Error: errStr}, nil
}

// appendHistory records one action. Same name/signature the rest of the
// codebase already calls (capture.go, handlers.go), so nothing else needed
// to change when this moved from a JSON file to SQLite.
func appendHistory(entry HistoryEntry) {
	dbMu.Lock()
	defer dbMu.Unlock()
	ipsJSON, _ := json.Marshal(entry.IPs)
	if _, err := db.Exec(
		`INSERT INTO history (time, action, ips, note, succeeded, error) VALUES (?, ?, ?, ?, ?, ?)`,
		entry.Time.UTC().Format(time.RFC3339Nano), entry.Action, string(ipsJSON), entry.Note, boolToInt(entry.Succeeded), entry.Error,
	); err != nil {
		fmt.Println("Log Guard: failed to write history entry:", err)
	}
}

// loadHistory returns the complete history, oldest first -- the same
// contract the old JSON-backed version had. Used by the full-log
// view/download only; everything else should use loadHistoryFiltered so only
// the rows actually displayed are pulled off disk.
func loadHistory() []HistoryEntry {
	rows, err := db.Query(`SELECT time, action, ips, note, succeeded, error FROM history ORDER BY id ASC`)
	if err != nil {
		fmt.Println("Log Guard: loadHistory query failed:", err)
		return nil
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		if e, err := scanHistoryRow(rows); err == nil {
			out = append(out, e)
		}
	}
	return out
}

// loadHistoryFiltered returns up to `limit` most recent rows (0 = no limit),
// oldest-first, optionally restricted to actions starting with one of
// prefixes (empty = no filter).
func loadHistoryFiltered(limit int, prefixes []string) []HistoryEntry {
	query := `SELECT time, action, ips, note, succeeded, error FROM history`
	var args []interface{}
	if len(prefixes) > 0 {
		conds := make([]string, len(prefixes))
		for i, p := range prefixes {
			conds[i] = "action LIKE ?"
			args = append(args, p+"%")
		}
		query += " WHERE (" + strings.Join(conds, " OR ") + ")"
	}
	query += " ORDER BY id DESC"
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		fmt.Println("Log Guard: loadHistoryFiltered query failed:", err)
		return nil
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		if e, err := scanHistoryRow(rows); err == nil {
			out = append(out, e)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// blockActions are the history actions that represent an actual edge block
// (as opposed to a "-detect" monitor-mode entry, a manual scan-based block,
// or an unblock/restart). Shared by the "Blocked at the edge" tile and the
// /api/stats endpoint so the two always agree on what counts as a block.
var blockActions = []string{"live-block", "blocklist-block", "rate-block", "external-block"}

// historyStats returns successful-block counts per action since startTime
// (zero value = all time), computed as a SQL aggregate instead of loading
// every row into memory to count them in Go.
func historyStats(startTime time.Time) (total int, byAction map[string]int) {
	byAction = map[string]int{}
	query := `SELECT action, COUNT(*) FROM history WHERE succeeded = 1 AND action IN (?, ?, ?, ?)`
	args := []interface{}{blockActions[0], blockActions[1], blockActions[2], blockActions[3]}
	if !startTime.IsZero() {
		query += " AND time >= ?"
		args = append(args, startTime.UTC().Format(time.RFC3339Nano))
	}
	query += " GROUP BY action"

	rows, err := db.Query(query, args...)
	if err != nil {
		fmt.Println("Log Guard: historyStats query failed:", err)
		return 0, byAction
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var count int
		if err := rows.Scan(&action, &count); err == nil {
			byAction[action] = count
			total += count
		}
	}
	return total, byAction
}

// pruneHistory deletes rows older than the configured retention window, or
// does nothing if the user chose to keep history forever.
func pruneHistory(s Settings) {
	if s.HistoryKeepForever {
		return
	}
	days := s.HistoryRetentionDays
	if days <= 0 {
		days = defaultSettings().HistoryRetentionDays
	}
	cutoff := time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339Nano)
	dbMu.Lock()
	defer dbMu.Unlock()
	if _, err := db.Exec(`DELETE FROM history WHERE time < ?`, cutoff); err != nil {
		fmt.Println("Log Guard: history prune failed:", err)
	}
}

// startHistoryPruner runs pruneHistory once at startup and then once an
// hour -- frequent enough that retention stays close to the configured
// window, infrequent enough to be free to run.
func startHistoryPruner() {
	go func() {
		for {
			pruneHistory(loadSettings())
			time.Sleep(1 * time.Hour)
		}
	}()
}

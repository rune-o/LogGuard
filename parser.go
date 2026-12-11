package main

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// logLineRe matches Zoraxy's request-log line shape, e.g.:
// [2026-12-02 22:16:24.106807] [router:host-http] [origin:example.com] [client: 1.2.3.4] [useragent: Mozilla/5.0 ...] GET /path?q=1 200
// Lines that are not request logs (e.g. "[internal] [system:info] ...") simply won't match.
var logLineRe = regexp.MustCompile(`^\[([^\]]+)\] \[router:([^\]]+)\] \[origin:([^\]]*)\] \[client: ([^\]]+)\] \[useragent: (.*)\] (GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) (\S+) (\d{3})\s*$`)

// LogEntry is one parsed request-log line.
type LogEntry struct {
	Time      string
	RouterTag string
	Origin    string
	ClientIP  string
	UserAgent string
	Method    string
	Path      string
	RawQuery  string
	Status    int
}

// parseLine returns (entry, true) if line is a recognized request-log line.
func parseLine(line string) (LogEntry, bool) {
	m := logLineRe.FindStringSubmatch(line)
	if m == nil {
		return LogEntry{}, false
	}
	status, _ := strconv.Atoi(m[8])
	fullPath := m[7]
	path, query := fullPath, ""
	if idx := strings.IndexByte(fullPath, '?'); idx >= 0 {
		path, query = fullPath[:idx], fullPath[idx+1:]
	}
	// client field is "ip" or "ip:port"-free per observed logs, but trim defensively
	client := strings.TrimSpace(m[4])
	return LogEntry{
		Time:      m[1],
		RouterTag: m[2],
		Origin:    m[3],
		ClientIP:  client,
		UserAgent: m[5],
		Method:    m[6],
		Path:      path,
		RawQuery:  query,
		Status:    status,
	}, true
}

// openLogFile opens path, transparently decompressing it if it ends in .gz.
func openLogFile(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return &gzipCloser{gz: gz, f: f}, nil
	}
	return f, nil
}

type gzipCloser struct {
	gz *gzip.Reader
	f  *os.File
}

func (g *gzipCloser) Read(p []byte) (int, error) { return g.gz.Read(p) }
func (g *gzipCloser) Close() error {
	g.gz.Close()
	return g.f.Close()
}

// forEachLine calls fn for every line in the log file at path (gzip-aware).
func forEachLine(path string, fn func(line string)) (int, error) {
	rc, err := openLogFile(path)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	scanner := bufio.NewScanner(rc)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	count := 0
	for scanner.Scan() {
		count++
		fn(scanner.Text())
	}
	return count, scanner.Err()
}

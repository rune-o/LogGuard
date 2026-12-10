package main

import (
	"regexp"
	"strings"
)

// builtinBadPaths are well-known exploit-probe paths/prefixes seen from scanners
// and worms. Matching is done against the request path only (query stripped),
// case-insensitively, with the path-depth and repo-browsing guards in matchBadPath.
var builtinBadPaths = []string{
	"/.env", "/.env.local", "/.env.production", "/.env.staging", "/.env.development",
	"/.env.test", "/.env.backup", "/.env.save", "/.env.bak", "/.env.old", "/.env.example.bak",
	"/.git/config", "/.git/head", "/.git/index",
	"/wp-login.php", "/wp-admin", "/wp-admin/setup-config.php", "/xmlrpc.php", "/wp-content/debug.log",
	"/.aws/credentials", "/.aws/config",
	"/.ssh/id_rsa", "/.ssh/id_rsa.pub", "/.ssh/authorized_keys",
	"/phpmyadmin", "/phpmyadmin/", "/pma", "/pma/",
	"/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
	"/actuator/health", "/actuator/env", "/actuator/gateway/routes", "/actuator",
	"/solr/admin/info/system",
	"/boaform/admin/formlogin", "/boaform/formlogin",
	"/cgi-bin/luci", "/hnap1", "/hnap1/",
	"/setup.cgi",
	"/.vscode/sftp.json",
	"/server-status",
	"/.htpasswd", "/.htaccess",
	"/telescope/requests",
	"/_profiler/phpinfo",
	"/config.json",
	"/geoserver/web",
	"/owa/auth/logon.aspx",
	"/remote/login",
	"/druid/indexer/v1/sampler",
	"/console/", "/console",
	// Added 2026-12-06 after comparing against an external IP-blocklist script's
	// coverage (see zoraxy-plugin-dev-gotchas memory): all root-anchored, same
	// precision-over-recall rule as above. Deliberately NOT adding a generic
	// "/.git/" prefix the way that script does -- Gitea/Forgejo's own git-over-
	// HTTP smart protocol legitimately uses URLs like "/owner/repo.git/info/refs",
	// which contain the literal substring ".git/" but don't start with it, so a
	// root-anchored prefix here is actually safe and that script's broader
	// substring match would have been a real false-positive risk on this setup.
	"/_ignition",
	"/manager/html", "/manager/text/list", "/manager/status",
	"/wp-json/wp/v2/users",
	"/shell.php", "/c99.php", "/wso.php",
	"/.docker/",
	"/debug/default/view",
	"/.svn/",
	"/solr/admin/",
	"/cgi-bin/",
}

// repoBrowsingHints: if a probe-looking path contains any of these, it's very
// likely a legitimate hit inside a self-hosted git UI (Gitea/GitLab/Forgejo)
// browsing an actual file named e.g. ".env.example", not a real probe.
var repoBrowsingHints = []string{
	"/src/", "/commit/", "/commits/", "/blame/", "/raw/", "/branch/", "/tag/", "/compare/", "/diff/",
}

// injectionSubstrings are checked against the lower-cased, unescaped path+query.
var injectionSubstrings = []string{
	"union select", "union+select", "union%20select",
	"or 1=1", "' or '1'='1", "\" or \"1\"=\"1",
	"<script", "javascript:", "onerror=",
	"../../../", "../../", "..%2f..%2f", "%2e%2e%2f%2e%2e%2f",
	"/etc/passwd", "cmd.exe", "/bin/sh", "bash -i",
	"base64_decode(", "eval(", "system(", "exec(", "passthru(",
	"wget http", "curl http", "; nc ", "powershell -enc",
	"think\\app", "invokefunction",
}

// unionSelectRegex catches whitespace/SQL-comment-obfuscated UNION SELECT
// evasions (e.g. "union/**/select", "union  all select") that the plain
// substring list above deliberately doesn't try to enumerate.
var unionSelectRegex = regexp.MustCompile(`(?i)union(\s|/\*.*?\*/|%20|\+){1,20}(all(\s|/\*.*?\*/|%20|\+){1,20})?select`)

// suspiciousUAStrings: known scanning/exploitation tool user agents (high-weight).
var suspiciousUAStrings = []string{
	"sqlmap", "nikto", "nmap", "masscan", "nessus", "acunetix", "nuclei",
	"zgrab", "gobuster", "dirbuster", "wpscan", "metasploit", "hydra",
	"netsparker", "openvas", "whatweb", "shodan", "dirsearch", "feroxbuster",
}

// weakUAStrings: generic scripting libraries, common but not alone decisive.
var weakUAStrings = []string{
	"python-requests", "libwww-perl", "go-http-client", "curl/", "wget/", "scrapy",
}

// benignUAStrings: known uptime/health-check monitors. Requests from these are
// excluded entirely (not just down-weighted) since they're self-inflicted
// traffic, not a threat -- found necessary after a real scan flagged an
// in-house Uptime-Kuma monitor purely on request volume.
var benignUAStrings = []string{
	"uptime-kuma", "pingdom", "uptimerobot", "statuscake", "better uptime",
	"betteruptime", "freshping", "site24x7", "healthchecks.io", "updown.io",
	"cronitor", "nagios", "zabbix", "prtg", "checkly", "hetrixtools",
}

func matchBenignUA(ua string) bool {
	lua := strings.ToLower(ua)
	for _, s := range benignUAStrings {
		if strings.Contains(lua, s) {
			return true
		}
	}
	return false
}

// matchBadPath reports whether path matches one of the curated exploit-probe
// patterns, guarding against false positives from legitimate repo browsing.
func matchBadPath(path string, extra []string) (bool, string) {
	lp := strings.ToLower(path)
	for _, hint := range repoBrowsingHints {
		if strings.Contains(lp, hint) {
			return false, ""
		}
	}
	candidates := make([]string, 0, len(builtinBadPaths)+len(extra))
	candidates = append(candidates, builtinBadPaths...)
	candidates = append(candidates, extra...)

	// Only exact-path and root-anchored-prefix matches are used deliberately:
	// a "last path segment" fallback was tried and dropped because generic
	// basenames (e.g. "login" in "/remote/login") false-positived on ordinary
	// app routes like "/user/login". Precision over recall here, since matches
	// feed an auto-block list.
	for _, pat := range candidates {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if lp == pat {
			return true, pat
		}
		if strings.HasPrefix(lp, pat) {
			return true, pat
		}
	}
	return false, ""
}

func matchInjection(pathAndQuery string) bool {
	lp := strings.ToLower(pathAndQuery)
	for _, s := range injectionSubstrings {
		if strings.Contains(lp, s) {
			return true
		}
	}
	return unionSelectRegex.MatchString(lp)
}

func matchSuspiciousUA(ua string) bool {
	lua := strings.ToLower(ua)
	for _, s := range suspiciousUAStrings {
		if strings.Contains(lua, s) {
			return true
		}
	}
	return false
}

func matchWeakUA(ua string) bool {
	lua := strings.ToLower(ua)
	for _, s := range weakUAStrings {
		if strings.Contains(lua, s) {
			return true
		}
	}
	return false
}

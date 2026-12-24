# Log Guard

A [Zoraxy](https://github.com/tobychui/zoraxy) reverse-proxy plugin that scans
access logs for bad-actor IPs and can block them — both as a one-off batch scan
and, more importantly, in real time at the proxy edge before a request ever
reaches your origin server.

## Features

Log Guard ships two complementary ways to catch and block bad actors:

- **Batch scan**: pick one or more Zoraxy access-log files (plain or
  `.gz`), scan them for suspicious clients, review a scored list of
  candidates with the evidence behind each score, then add selected IPs to
  Zoraxy's blacklist — instantly via Zoraxy's live API, or by editing the
  access-rule file directly (which needs a restart to take effect).
- **Real-time edge protection**: four independent detection engines inspect
  every request as it arrives, each with its own **Off / Monitor / Enforce**
  switch so you can trust each one at its own pace:

  | Engine | What it checks | Notes |
  |---|---|---|
  | **Rule engine** | Curated exploit-path, SQL/command-injection, and scanner-user-agent signatures | No external dependency |
  | **Public Blocklist** | AbuseIPDB (community-reported individual IPs) + FireHOL level1 (curated CIDR aggregate of Spamhaus/dshield/Feodo) | AbuseIPDB needs a free API key; FireHOL needs none |
  | **Rate Limit** | Requests/minute from one client IP to one host | Catches high-volume scanning that looks content-wise "normal" |
  | **External Reports** | IPs POSTed in from elsewhere on your network | Token-gated `POST /api/report`, for scripts that see things Zoraxy's access log can't (e.g. an app's own auth-failure log) |

  A match in **Enforce** mode is blocked immediately and the client IP is
  added to Zoraxy's live blacklist with no restart required. **Monitor** mode
  only logs what *would* have been blocked, so a new engine (or a changed
  threshold) can be watched safely before it's trusted to enforce.

- **Dashboard**: live blacklist search/unblock (server-side lookup — the full
  blacklist, which can run into the tens of thousands of entries, is never
  sent to the browser), a Statistics panel (total blocked + per-engine
  breakdown, with a Last 24h / 7 days / 14 days / All-time toggle), per-engine
  status tiles, and a full audit-trail history view.

## How it works

Log Guard is a Zoraxy `PluginType_Router` plugin: it registers dynamic-capture
sniff/ingress handlers (`capture.go`) that Zoraxy calls on every request to a
host the plugin has been enabled on. The sniff handler runs all four real-time
engines (independently of each other and of the batch scanner) and decides
block/allow/log before the request is proxied onward.

The batch scanner (`scanner.go`, `parser.go`, `rules.go`) is a separate,
on-demand path: it parses a chosen log file, scores each client IP against the
same signature set the rule engine uses, and hands the UI a reviewable list
rather than acting automatically.

Both paths share one blacklist (via Zoraxy's own live blacklist API,
`zoraxyapi.go`) and one action history, so every block — whatever triggered
it — is auditable in the same place.

## Requirements

- A running [Zoraxy](https://zoraxy.aroz.org/) instance with plugin support.
- Access to Zoraxy's Docker socket if you want the "restart to apply" path for
  batch-blocked IPs (not needed for live/edge blocking, which takes effect
  instantly with no restart).
- Read access to Zoraxy's access-log folder for the batch scanner.
- Go 1.23+ to build (see [Building](#building) — this project is normally
  built in a throwaway `golang:1.23-alpine` container rather than requiring a
  local Go install).

## Installation

Zoraxy discovers a plugin's binary by folder/filename convention: the compiled
binary must be named exactly like its containing folder.

1. Build the binary (see [Building](#building)) and name it `Log Guard`.
2. Place it at `<zoraxy>/plugin/Log Guard/Log Guard`.
3. Restart Zoraxy (or reload plugins) so it's picked up.
4. In Zoraxy's admin UI, open **Plugins → Plugin List**, find Log Guard, and
   click **Start** to enable the plugin itself (this alone does not protect
   any host yet — see the next step).
5. **One-time manual step per host you want protected** — Zoraxy attaches
   plugins to proxy rules by tag, not directly, so this is three small steps
   across two sidebar sections:
   1. Under **Reverse Proxy → HTTP Proxy**, open the host you want protected
      and add a tag to it, e.g. `logguard` (any name works, as long as you
      reuse it in the next step).
   2. Under **Plugins → Plugin Map**, pick that tag from the dropdown.
   3. Find Log Guard under "Unassigned Plugins" and click the green **→**
      arrow to move it into "Assigned Plugins" for that tag.

   Repeat step 5 (add the same tag to the rule) for every other host you want
   protected — step 5.2/5.3 only need doing once, since the tag is now mapped
   to Log Guard. Real-time protection only applies to hosts tagged this way;
   Log Guard can't enable itself there.

### Building

No local Go install is assumed. From the repo root, in any environment with
Docker:

```sh
docker run --rm -v "$(pwd)":/src -w /src golang:1.23-alpine sh -c \
  "go mod tidy && go build -o 'Log Guard' . && go vet ./... && gofmt -l ."
```

This produces a `Log Guard` binary in the repo root. Copy it into place with
a `.new` suffix and an atomic `mv` over any previously running binary — a
plain `cp` onto a binary that's currently running fails with "text file busy".

## Configuration

All settings are editable from the dashboard's **Settings** panel and persist
to `logguard-settings.json` next to the binary. Defaults shown below.

| Setting | JSON key | Default | Notes |
|---|---|---|---|
| Log folder | `log_folder` | `/opt/zoraxy/config/log` | Where the batch scanner looks for `.log`/`.log.gz` files |
| Access rule file | `access_rule_file` | `/opt/zoraxy/config/conf/access/default.json` | Edited directly for the file-fallback block path |
| Docker socket | `docker_socket` | `/var/run/docker.sock` | Used only for the optional "block & restart Zoraxy" action |
| Container name | `container_name` | `zoraxy` | Container to restart |
| Score threshold | `score_threshold` | `30` | Batch-scan candidates at or above this score are flagged |
| Custom bad-path patterns | `custom_bad_paths` | *(none)* | Extra path patterns, one per line, on top of the built-in signature set |
| Never-flag IPs/CIDRs | `exclude_ips` | *(none)* | Always skipped by every engine |
| Live Protection mode | `live_mode` | `monitor` | Rule engine: `off` / `monitor` / `enforce` |
| Public Blocklist mode | `blocklist_mode` | `monitor` | AbuseIPDB + FireHOL combined switch |
| AbuseIPDB API key | `abuseipdb_key` | *(none)* | Optional — FireHOL works without one |
| AbuseIPDB refresh interval | `blocklist_refresh_minutes` | `720` | Minimum `360` (6h) — the free-tier blacklist endpoint caps at 5 requests/day |
| FireHOL refresh interval | `firehol_refresh_minutes` | `60` | Minimum `10` — no key, no rate limit, uses conditional GET |
| Rate Limit mode | `rate_limit_mode` | `monitor` | `off` / `monitor` / `enforce` |
| Rate Limit threshold | `rate_limit_per_minute` | `120` | Requests/minute from one IP to one host, minimum `10` |
| External Reports mode | `external_mode` | `monitor` | `off` / `monitor` / `enforce` |
| External Reports token | `external_token` | *(none)* | Shared secret required in `X-LogGuard-Token`; empty = endpoint refuses everything |
| Debug | `debug` | `false` | Logs every live sniff decision to the container's stdout — noisy |
| History retention (days) | `history_retention_days` | `180` | Older history rows are pruned hourly |
| Keep history forever | `history_keep_forever` | `false` | Ignores the retention setting above |

Every engine is independent: any one of them can be `off`, `monitor`, or
`enforce` regardless of what the others are set to. **Because Zoraxy's
blacklist is global across every host it fronts, a false positive from any
engine in Enforce mode blocks that IP everywhere** — run a new engine (or a
lowered threshold) in Monitor for at least a day and check for false positives
before trusting it to Enforce.

## API reference

All endpoints are served under the plugin's own `/plugin.ui/<plugin-id>/`
path through Zoraxy, and require the `X-CSRF-Token` header Zoraxy's admin UI
attaches automatically (see [Gotchas](#gotchas-worth-knowing)).

| Method & path | Purpose |
|---|---|
| `GET /api/settings` | Current settings |
| `POST /api/settings` | Save settings (full object) |
| `GET /api/logs` | List discoverable log files in the configured folder |
| `POST /api/scan` | Run the batch scanner over selected log files |
| `POST /api/block` | Add IP(s) to the blacklist (live API, falling back to file+restart) |
| `POST /api/restart` | Restart the Zoraxy container |
| `GET /api/history` | Action history. Query params: `limit`, `prefix` (comma-separated action prefixes, e.g. `live-,blocklist-`) |
| `GET /api/history/download` | Full history as a plain-text log |
| `GET /api/stats` | Total + per-engine successful-block counts. Query param `range`: `24h` / `7d` / `14d` / omitted = all-time |
| `GET /api/blacklist-count` | Current blacklist/whitelist sizes |
| `POST /api/blacklist-search` | Look up specific IPs against the live blacklist (server-side — never ships the full list to the browser) |
| `POST /api/unblock` | Remove IP(s) from the blacklist |
| `GET /api/blocklist-status` | Public Blocklist engine's cache freshness/counts per source |
| `POST /api/report` | External-report ingest. Requires header `X-LogGuard-Token`; body `{"ip","reason","source"}` |

## Data & storage

Everything Log Guard persists lives next to its binary:

- `logguard-settings.json` — settings.
- `logguard-history.db` — action history (SQLite). Unlimited retention by
  default policy, pruned per the `history_retention_days` setting.
- `logguard-blocklist-cache.json` / `logguard-firehol-cache.json` — cached
  Public Blocklist sources, persisted across restarts so a routine restart
  never forces a re-fetch (important for AbuseIPDB's 5-requests/day cap).

## Gotchas worth knowing

- Zoraxy loads every plugin's admin UI in an iframe sandboxed as
  `allow-scripts allow-same-origin` only — no downloads, popups, or
  `alert()`/`confirm()`/`prompt()`. Don't rely on `alert()` for error
  surfacing; write errors into the page instead.
- Zoraxy's `/plugin/api/blacklist/list` endpoint returns a JSON **array**, not
  a map.
- The plugin's internal listen port is randomized on every launch — find it
  via `docker logs <container> | grep "started at"` rather than caching it.
- A write request to a plugin's `/plugin.ui/*` route needs header
  `X-CSRF-Token` (read from the `<meta name="zoraxy.csrf.Token">` tag Zoraxy
  injects) or Zoraxy's proxy 403s it.

## Releasing

1. Bump `VersionMajor`/`VersionMinor`/`VersionPatch` in `main.go`'s `IntroSpect`.
2. Regenerate `.introspect`: build the binary and run it with `-introspect`,
   then overwrite the `.introspect` file at the repo root with its output.
3. Commit both changes, then tag: `git tag vX.Y.Z && git push --tags`.
4. The `Release` GitHub Actions workflow builds `linux/amd64` and
   `linux/arm64` binaries (named `logguard_<os>_<arch>`, matching the
   Zoraxy plugin-store indexer's default convention for a dotted plugin ID)
   and publishes them to a GitHub Release automatically.

## Status

Actively used in production. See the project's running log for detailed
history and decisions behind the current design.

## License

MIT — see [LICENSE](LICENSE).

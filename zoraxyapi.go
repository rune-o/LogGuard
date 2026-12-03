package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	plugin "pm.rune.zoraxy/logguard/mod/zoraxy_plugin"
)

// runtimeCfg is set once in main() right after Zoraxy configures this plugin.
// It carries the per-launch API key and Zoraxy's own admin port, used to call
// back into Zoraxy's live management API (no restart required).
var runtimeCfg *plugin.ConfigureSpec

// The blacklist list can run into the tens of thousands of entries, so give
// fetching/decoding it plenty of room on top of the usual short calls.
var zoraxyHTTPClient = &http.Client{Timeout: 30 * time.Second}

// callZoraxyAPI calls one of Zoraxy's plugin-permitted endpoints with the
// bearer key handed to us in ConfigureSpec. query is appended to the URL
// as-is; form, if non-nil, is sent as the POST body. Some Zoraxy handlers
// (e.g. blacklist/ip/add) read some params from the query string and others
// from the POST form body, so both are supported independently.
func callZoraxyAPI(method, path, query string, form url.Values) (*http.Response, error) {
	if runtimeCfg == nil || runtimeCfg.APIKey == "" {
		return nil, fmt.Errorf("no Zoraxy API key available (plugin has no permitted_api_endpoints, or not yet configured)")
	}
	u := fmt.Sprintf("http://127.0.0.1:%d%s", runtimeCfg.ZoraxyPort, path)
	if query != "" {
		u += "?" + query
	}

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Authorization", "Bearer "+runtimeCfg.APIKey)
	return zoraxyHTTPClient.Do(req)
}

// liveBlacklistAddIP adds ip to Zoraxy's live (in-memory + persisted) IP
// blacklist via its plugin API. This takes effect immediately for all future
// requests, on every host, with no restart needed.
func liveBlacklistAddIP(ip, comment string) error {
	form := url.Values{"ip": {ip}}
	query := "comment=" + url.QueryEscape(comment)
	resp, err := callZoraxyAPI(http.MethodPost, "/plugin/api/blacklist/ip/add", query, form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("zoraxy returned %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// liveBlacklistRemoveIP removes ip from Zoraxy's live IP blacklist via its
// plugin API. Takes effect immediately, no restart needed.
func liveBlacklistRemoveIP(ip string) error {
	form := url.Values{"ip": {ip}}
	resp, err := callZoraxyAPI(http.MethodPost, "/plugin/api/blacklist/ip/remove", "", form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("zoraxy returned %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// liveBlacklistListIPs fetches Zoraxy's current live IP blacklist via its
// plugin API, so we can avoid re-adding IPs that are already blocked without
// needing to read (or guess the path to) the on-disk access-rule file.
//
// Zoraxy's response shape here isn't nailed down by its SDK docs, so this
// tries the shapes actually observed/plausible rather than assuming one:
// a map of ip->comment, a bare array of ip strings, or an array of
// {ip, comment} objects.
func liveBlacklistListIPs() (map[string]string, error) {
	resp, err := callZoraxyAPI(http.MethodGet, "/plugin/api/blacklist/list", "type=ip", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zoraxy returned %d: %s", resp.StatusCode, string(body))
	}

	var asMap map[string]string
	if err := json.Unmarshal(body, &asMap); err == nil {
		return asMap, nil
	}
	var asStrings []string
	if err := json.Unmarshal(body, &asStrings); err == nil {
		out := make(map[string]string, len(asStrings))
		for _, ip := range asStrings {
			out[ip] = ""
		}
		return out, nil
	}
	var asObjects []struct {
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	}
	if err := json.Unmarshal(body, &asObjects); err == nil {
		out := make(map[string]string, len(asObjects))
		for _, o := range asObjects {
			out[o.IP] = o.Comment
		}
		return out, nil
	}

	snippet := string(body)
	if len(snippet) > 300 {
		snippet = snippet[:300]
	}
	return nil, fmt.Errorf("unrecognized blacklist/list response shape: %s", snippet)
}

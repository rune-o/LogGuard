package main

import (
	"embed"
	"fmt"
	"net/http"
	"strconv"

	plugin "pm.rune.zoraxy/logguard/mod/zoraxy_plugin"
)

const (
	PLUGIN_ID = "pm.rune.zoraxy.logguard"
	UI_PATH   = "/"
	WEB_ROOT  = "/www"
)

//go:embed www/*
var content embed.FS

func main() {
	cfg, err := plugin.ServeAndRecvSpec(&plugin.IntroSpect{
		ID:            PLUGIN_ID,
		Name:          "Log Guard",
		Author:        "Rune",
		AuthorContact: "https://github.com/rune-o",
		Description:   "Scans Zoraxy's access log for suspicious clients and can block them live at the proxy edge, in real time, before requests reach your origin servers.",
		URL:           "https://github.com/rune-o/LogGuard",
		Type:          plugin.PluginType_Router,
		VersionMajor:  2,
		VersionMinor:  1,
		VersionPatch:  0,

		DynamicCaptureSniff:   DYNAMIC_SNIFF,
		DynamicCaptureIngress: DYNAMIC_INGRESS,

		UIPath: UI_PATH,

		PermittedAPIEndpoints: []plugin.PermittedAPIEndpoint{
			{
				Method:   http.MethodPost,
				Endpoint: "/plugin/api/blacklist/ip/add",
				Reason:   "Add a detected bad-actor IP to Zoraxy's live blacklist immediately, without requiring a restart",
			},
			{
				Method:   http.MethodGet,
				Endpoint: "/plugin/api/blacklist/list",
				Reason:   "Check whether an IP is already blacklisted, and show the current blacklist size in the UI",
			},
			{
				Method:   http.MethodPost,
				Endpoint: "/plugin/api/blacklist/ip/remove",
				Reason:   "Let the operator search for and unblock a specific IP from the UI",
			},
		},
	})
	if err != nil {
		panic(err)
	}
	runtimeCfg = cfg

	if err := openHistoryDB(); err != nil {
		panic(err)
	}

	embedWebRouter := plugin.NewPluginEmbedUIRouter(PLUGIN_ID, &content, WEB_ROOT, UI_PATH)
	embedWebRouter.RegisterTerminateHandler(func() {
		closeHistoryDB()
		fmt.Println("Log Guard plugin exiting")
	}, nil)

	embedWebRouter.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			handlePostSettings(w, r)
			return
		}
		handleGetSettings(w, r)
	}, nil)
	embedWebRouter.HandleFunc("/api/logs", handleListLogs, nil)
	embedWebRouter.HandleFunc("/api/scan", handleScan, nil)
	embedWebRouter.HandleFunc("/api/block", handleBlock, nil)
	embedWebRouter.HandleFunc("/api/restart", handleRestart, nil)
	embedWebRouter.HandleFunc("/api/history", handleHistory, nil)
	embedWebRouter.HandleFunc("/api/history/download", handleHistoryDownload, nil)
	embedWebRouter.HandleFunc("/api/stats", handleStats, nil)
	embedWebRouter.HandleFunc("/api/blacklist-count", handleBlacklistCount, nil)
	embedWebRouter.HandleFunc("/api/blacklist-search", handleBlacklistSearch, nil)
	embedWebRouter.HandleFunc("/api/unblock", handleUnblock, nil)
	embedWebRouter.HandleFunc("/api/blocklist-status", handleBlocklistStatus, nil)
	embedWebRouter.HandleFunc("/api/report", handleReport, nil)

	registerCaptureHandlers()
	startBlocklistRefresher()
	startRateCleanup()
	startHistoryPruner()

	// Browsers cache the plugin's iframe page aggressively since it's served
	// at a stable URL across restarts; without this, a page a user had open
	// from before a Log Guard update can keep stale JS indefinitely (e.g. UI
	// markup for a new settings card loading before its save handler was
	// wired up), with no visible error -- buttons that look present just do
	// nothing.
	noCacheUI := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		embedWebRouter.Handler().ServeHTTP(w, r)
	}
	http.HandleFunc(UI_PATH, noCacheUI)
	addr := "127.0.0.1:" + strconv.Itoa(runtimeCfg.Port)
	fmt.Println("Log Guard started at http://" + addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		panic(err)
	}
}

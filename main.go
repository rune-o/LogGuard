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
	runtimeCfg, err := plugin.ServeAndRecvSpec(&plugin.IntroSpect{
		ID:            PLUGIN_ID,
		Name:          "Log Guard",
		Author:        "Rune",
		AuthorContact: "",
		Description:   "Scans Zoraxy's own access log for suspicious clients (exploit-path probes, injection attempts, scanning behaviour) and lets you add them to the IP blacklist, then restarts Zoraxy to apply it.",
		URL:           "",
		Type:          plugin.PluginType_Utilities,
		VersionMajor:  1,
		VersionMinor:  0,
		VersionPatch:  0,
		UIPath:        UI_PATH,
	})
	if err != nil {
		panic(err)
	}

	embedWebRouter := plugin.NewPluginEmbedUIRouter(PLUGIN_ID, &content, WEB_ROOT, UI_PATH)
	embedWebRouter.RegisterTerminateHandler(func() {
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
	embedWebRouter.HandleFunc("/api/blacklist-count", handleBlacklistCount, nil)

	http.Handle(UI_PATH, embedWebRouter.Handler())
	addr := "127.0.0.1:" + strconv.Itoa(runtimeCfg.Port)
	fmt.Println("Log Guard started at http://" + addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		panic(err)
	}
}

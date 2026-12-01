package nodecore

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"winex-consensus"
)

type NodeEngine = consensus.NodeEngine

func getHomeDataDir() string {
	appData := os.Getenv("APPDATA")
	if appData != "" {
		return filepath.Join(appData, "WINEX")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".winex")
}

func Run(host string, port int) {
	dataPath := filepath.Join(getHomeDataDir(), "chain.state.json")
	engine := consensus.NewNodeEngine(dataPath, []string{"https://winexcoin.com"})

	TryAutoUPnP(port)
	StartLANAutoDiscovery(engine, port)

	// Keep the embedded node in sync with the reference network (full replay-verified sync).
	engine.StartSyncLoop([]string{"https://winexcoin.com"}, 20*time.Second, func(string, ...interface{}) {}, make(chan struct{}))

	mux := http.NewServeMux()
	mux.HandleFunc("/api/balance/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetBalance(strings.TrimPrefix(r.URL.Path, "/api/balance/")), 200)
	})
	consensus.RegisterTxRoutes(mux, engine)

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetStatus(), 200)
	})
	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetStatus(), 200)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetStatus(), 200)
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetStatus(), 200)
	})
	mux.HandleFunc("/api/blocks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetBlocks(50), 200)
	})
	mux.HandleFunc("/api/mining/template", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = consensus.WriteJSON(w, engine.GetMiningTemplate(), 200)
	})

	server := &http.Server{
		Addr:        fmt.Sprintf("%s:%d", host, port),
		Handler:     mux,
		ReadTimeout: 10 * time.Second,
	}
	_ = server.ListenAndServe()
}

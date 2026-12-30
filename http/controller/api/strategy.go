package api

import (
	"encoding/json"
	"os"
	"time"
)

// StrategyOptions matches the heartbeat strategy payload consumed by the
// RustDesk/L-desk client (hbbs_http/sync.rs: StrategyOptions).
type StrategyOptions struct {
	ConfigOptions map[string]string `json:"config_options,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
}

// strategyFile is a server-local JSON file mapping peer IDs (and an optional
// "default" entry) to client config options, for example:
//
//	{
//	  "default": {"config_options": {"av1-test": "N"}},
//	  "505737006": {"config_options": {"av1-test": "N"}}
//	}
//
// It is intentionally read at heartbeat time so operators can update
// strategies without restarting the API service. Override the location with
// RUSTDESK_API_STRATEGY_FILE if needed.
func strategyFile() string {
	if p := os.Getenv("RUSTDESK_API_STRATEGY_FILE"); p != "" {
		return p
	}
	return "./data/strategy.json"
}

// GetStrategyForPeer returns the strategy configured for the peer and a
// modification timestamp derived from the strategy file. The timestamp lets
// clients skip re-applying unchanged options.
func GetStrategyForPeer(peerID string) (*StrategyOptions, int64) {
	path := strategyFile()
	fi, err := os.Stat(path)
	if err != nil {
		return nil, 0
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil, 0
	}
	var strategies map[string]StrategyOptions
	if err := json.Unmarshal(data, &strategies); err != nil {
		return nil, 0
	}
	strategy, ok := strategies[peerID]
	if !ok {
		strategy, ok = strategies["default"]
	}
	if !ok || (len(strategy.ConfigOptions) == 0 && len(strategy.Extra) == 0) {
		return nil, 0
	}
	modifiedAt := fi.ModTime().UnixNano()
	if modifiedAt <= 0 {
		modifiedAt = time.Now().UnixNano()
	}
	return &strategy, modifiedAt
}

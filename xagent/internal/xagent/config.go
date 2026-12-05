package xagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// UserConfig represents optional user overrides in ~/.config/xagent/config.json.
type UserConfig struct {
	AuthMode string      `json:"auth_mode,omitempty"`
	Models   []ModelSpec `json:"models,omitempty"`
}

var (
	configMu     sync.RWMutex
	activeConfig *UserConfig
)

// UserConfigPath returns ~/.config/xagent/config.json (or $XAGENT_CONFIG if set).
func UserConfigPath(home string) string {
	if p := os.Getenv("XAGENT_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(home, ".config", "xagent", "config.json")
}

// ActiveConfig returns the currently loaded UserConfig, or nil if none is loaded.
func ActiveConfig() *UserConfig {
	configMu.RLock()
	defer configMu.RUnlock()
	return activeConfig
}

// LoadUserConfig loads optional overrides from ~/.config/xagent/config.json.
// Missing config files are not an error.
func LoadUserConfig(home string) (*UserConfig, error) {
	path := UserConfigPath(home)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			configMu.Lock()
			activeConfig = nil
			configMu.Unlock()
			return nil, nil
		}
		return nil, err
	}
	var cfg UserConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.AuthMode != "" {
		if _, err := ParseAuthMode(cfg.AuthMode); err != nil {
			return nil, err
		}
	}
	// Enforce the universal high thinking cap on any user-supplied model specs.
	for i := range cfg.Models {
		m := &cfg.Models[i]
		if len(m.AllowedEfforts) == 0 {
			m.AllowedEfforts = []string{"low", "medium", "high"}
		} else {
			filtered := make([]string, 0, len(m.AllowedEfforts))
			for _, eff := range m.AllowedEfforts {
				n := normalizeKey(eff)
				if n == "low" || n == "medium" || n == "high" {
					filtered = append(filtered, n)
				}
			}
			if len(filtered) == 0 {
				filtered = []string{"low", "medium", "high"}
			}
			m.AllowedEfforts = filtered
		}
		m.DefaultEffort = m.ClampEffort(m.DefaultEffort)
		if m.DefaultEffort == "" {
			m.DefaultEffort = "high"
		}
	}
	configMu.Lock()
	activeConfig = &cfg
	configMu.Unlock()
	return &cfg, nil
}

// EffectiveModels returns PreferredModels merged with any user overrides from ~/.config/xagent/config.json.
func EffectiveModels() []ModelSpec {
	base := make([]ModelSpec, len(PreferredModels))
	copy(base, PreferredModels)

	cfg := ActiveConfig()
	if cfg == nil || len(cfg.Models) == 0 {
		return base
	}
	idxByCanon := map[string]int{}
	for i, m := range base {
		idxByCanon[normalizeKey(m.Canonical)] = i
	}
	for _, override := range cfg.Models {
		k := normalizeKey(override.Canonical)
		if k == "" {
			continue
		}
		if idx, ok := idxByCanon[k]; ok {
			base[idx] = override
		} else {
			idxByCanon[k] = len(base)
			base = append(base, override)
		}
	}
	return base
}

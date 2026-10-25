package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/0x3e4/tempeh/internal/engine"
)

// RuleModes are per-rule mode overrides set at runtime (for example
// promoting a shadow rule to enforce). They take precedence over what the
// rule files say and are persisted so they survive restarts.
type RuleModes struct {
	mu   sync.Mutex
	m    map[string]engine.Mode
	file string
}

// NewRuleModes loads overrides from file if it exists. An empty file name
// keeps them in memory only.
func NewRuleModes(file string) (*RuleModes, error) {
	r := &RuleModes{m: map[string]engine.Mode{}, file: file}
	if file == "" {
		return r, nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &r.m); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for id, m := range r.m {
		if !validMode(m) {
			return nil, fmt.Errorf("%s: rule %s: invalid mode %q", file, id, m)
		}
	}
	return r, nil
}

func validMode(m engine.Mode) bool {
	return m == engine.ModeEnforce || m == engine.ModeShadow || m == engine.ModeOff
}

// Set overrides the mode of a rule; an empty mode removes the override.
func (r *RuleModes) Set(id string, mode engine.Mode) error {
	if mode != "" && !validMode(mode) {
		return fmt.Errorf("invalid mode %q (want enforce, shadow or off)", mode)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if mode == "" {
		delete(r.m, id)
	} else {
		r.m[id] = mode
	}
	if r.file == "" {
		return nil
	}
	data, err := json.MarshalIndent(r.m, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(r.file, data, 0o640)
}

// All returns a copy of the overrides.
func (r *RuleModes) All() map[string]engine.Mode {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]engine.Mode, len(r.m))
	for k, v := range r.m {
		out[k] = v
	}
	return out
}

package privacy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// File keeps the key state in a file (next to bans.json), written whole
// each time so nothing of an earlier key stays in it.
type File string

// Load reads the state, "" when the file is not there yet.
func (f File) Load() (string, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// Save writes the state, readable only by tempeh.
func (f File) Save(state string) error {
	tmp, err := os.CreateTemp(filepath.Dir(string(f)), ".privacy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(state); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), string(f))
}

// HashStore is a shared hash (the cluster's Set).
type HashStore interface {
	Load() (map[string]string, int64, error)
	Put(pairs ...string) error
}

// InSet keeps the key state in one field of a shared hash, for workers on
// several hosts (cluster.redis).
func InSet(h HashStore) Store { return setStore{h} }

type setStore struct{ h HashStore }

func (s setStore) Load() (string, error) {
	m, _, err := s.h.Load()
	return m["key"], err
}

func (s setStore) Save(state string) error { return s.h.Put("key", state) }

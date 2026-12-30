package state

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Token struct {
	Name    string    `json:"name"`
	Owner   string    `json:"owner,omitempty"`
	Kind    string    `json:"kind,omitempty"`
	Token   string    `json:"token"`
	Created time.Time `json:"created"`
}

type Ban struct {
	Prefix  string    `json:"prefix"`
	Reason  string    `json:"reason,omitempty"`
	Created time.Time `json:"created"`
}

type UpstreamOverride struct {
	Servers  []string `json:"servers"`
	Fallback []string `json:"fallback"`
}

type BlockOverride struct {
	Enabled bool     `json:"enabled"`
	Allow   []string `json:"allow"`
	Domains []string `json:"domains"`
}

// Both state.json and the admin API must distinguish false from missing or null.
func (b *BlockOverride) UnmarshalJSON(raw []byte) error {
	var v struct {
		Enabled *bool    `json:"enabled"`
		Allow   []string `json:"allow"`
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if v.Enabled == nil {
		return errors.New("не задано поле enabled")
	}
	*b = BlockOverride{Enabled: *v.Enabled, Allow: v.Allow, Domains: v.Domains}
	return nil
}

type Data struct {
	Tokens          []Token           `json:"tokens"`
	Revoked         []string          `json:"revoked"`
	Bans            []Ban             `json:"bans"`
	StrictProxy     *bool             `json:"strict_proxy,omitempty"`
	Upstream        *UpstreamOverride `json:"upstream,omitempty"`
	UpstreamInvalid string            `json:"-"`
	Block           *BlockOverride    `json:"block,omitempty"`
	BlockInvalid    string            `json:"-"`
	Locks           map[string]string `json:"locks,omitempty"`
}

type Store struct {
	path string
	mu   sync.Mutex
	d    Data
}

func Open(path string) (*Store, error) {
	s := &Store{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	type dataJSON Data
	var aux struct {
		*dataJSON
		Upstream json.RawMessage `json:"upstream,omitempty"`
		Block    json.RawMessage `json:"block,omitempty"`
	}
	aux.dataJSON = (*dataJSON)(&s.d)
	if err := json.Unmarshal(raw, &aux); err != nil {
		return nil, err
	}
	if len(aux.Upstream) > 0 && string(aux.Upstream) != "null" {
		var ov UpstreamOverride
		if err := json.Unmarshal(aux.Upstream, &ov); err != nil {
			s.d.Upstream = nil
			s.d.UpstreamInvalid = "поле upstream в state.json некорректно: " + err.Error()
		} else {
			s.d.Upstream = &ov
		}
	}
	if len(aux.Block) > 0 && string(aux.Block) != "null" {
		var ov BlockOverride
		if err := json.Unmarshal(aux.Block, &ov); err != nil {
			s.d.Block = nil
			s.d.BlockInvalid = "поле block в state.json некорректно: " + err.Error()
		} else {
			s.d.Block = &ov
		}
	}
	return s, nil
}

func (s *Store) Get() Data {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.d)
}

func (s *Store) Update(fn func(*Data) error) (Data, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clone(s.d)
	if err := fn(&next); err != nil {
		return clone(s.d), err
	}
	if next.Upstream != nil {
		next.UpstreamInvalid = ""
	}
	if next.Block != nil {
		next.BlockInvalid = ""
	}
	if err := s.save(next); err != nil {
		return clone(s.d), err
	}
	s.d = next
	return clone(next), nil
}

func (s *Store) save(d Data) error {
	if s.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

func clone(d Data) Data {
	out := Data{
		Tokens:          append([]Token(nil), d.Tokens...),
		Revoked:         append([]string(nil), d.Revoked...),
		Bans:            append([]Ban(nil), d.Bans...),
		UpstreamInvalid: d.UpstreamInvalid,
		BlockInvalid:    d.BlockInvalid,
	}
	if d.StrictProxy != nil {
		v := *d.StrictProxy
		out.StrictProxy = &v
	}
	if d.Upstream != nil {
		out.Upstream = &UpstreamOverride{
			Servers:  append([]string(nil), d.Upstream.Servers...),
			Fallback: append([]string(nil), d.Upstream.Fallback...),
		}
	}
	if d.Block != nil {
		out.Block = &BlockOverride{
			Enabled: d.Block.Enabled,
			Allow:   copyStrings(d.Block.Allow),
			Domains: copyStrings(d.Block.Domains),
		}
	}
	if d.Locks != nil {
		out.Locks = make(map[string]string, len(d.Locks))
		for k, v := range d.Locks {
			out.Locks[k] = v
		}
	}
	return out
}

func copyStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

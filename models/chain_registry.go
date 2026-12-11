package models

// chain_registry.go is the in-memory catalogue of AttackChain definitions
// loaded from disk at startup. The runtime and the analytics endpoint
// both resolve a chain by id through this registry rather than re-parsing
// files on each request, so a chain file that fails validation at boot
// causes a loud startup error rather than per-request 500s.

import (
	"fmt"
	"io/ioutil"
	"path/filepath"
	"strings"
	"sync"
)

// chainRegistry is a process-wide lookup from AttackChain.Id to a parsed,
// validated chain. The RWMutex permits many readers (per-request lookups
// from controllers) while LoadChains holds a write lock during reload.
type chainRegistry struct {
	mu     sync.RWMutex
	chains map[string]*AttackChain
}

var defaultChainRegistry = &chainRegistry{chains: map[string]*AttackChain{}}

// LoadChainsFromDir walks the given directory for *.json chain files,
// parses and validates each, and registers them by id. A file that fails
// to parse or validate is returned as a (path, error) in the summary;
// callers decide whether a single bad file should abort startup.
//
// Chains are swapped in atomically — the registry is replaced only after
// every file has been parsed and validated, so a partial reload cannot
// leave the catalogue in a half-updated state.
type ChainLoadError struct {
	Path    string
	Message string
}

func (e ChainLoadError) Error() string { return fmt.Sprintf("%s: %s", e.Path, e.Message) }

func LoadChainsFromDir(dir string) ([]*AttackChain, []ChainLoadError, error) {
	entries, err := ioutil.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("chain_registry: read dir %q: %w", dir, err)
	}
	loaded := make([]*AttackChain, 0, len(entries))
	issues := make([]ChainLoadError, 0)
	seen := map[string]string{}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		data, rerr := ioutil.ReadFile(path)
		if rerr != nil {
			issues = append(issues, ChainLoadError{Path: path, Message: rerr.Error()})
			continue
		}
		c, perr := ParseChainJSON(data)
		if perr != nil {
			issues = append(issues, ChainLoadError{Path: path, Message: perr.Error()})
			continue
		}
		if prior, dup := seen[c.Id]; dup {
			issues = append(issues, ChainLoadError{
				Path:    path,
				Message: fmt.Sprintf("duplicate chain id %q also defined by %s", c.Id, prior),
			})
			continue
		}
		seen[c.Id] = path
		loaded = append(loaded, c)
	}

	// Swap atomically after the whole batch is parsed.
	next := make(map[string]*AttackChain, len(loaded))
	for _, c := range loaded {
		next[c.Id] = c
	}
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains = next
	defaultChainRegistry.mu.Unlock()

	return loaded, issues, nil
}

// GetChain returns the AttackChain registered under the given id, or nil
// if no such chain exists. The returned pointer is shared across callers
// and must not be mutated — the registry hands out the same struct by
// design so hot reload replaces it atomically for every reader.
func GetChain(id string) *AttackChain {
	defaultChainRegistry.mu.RLock()
	defer defaultChainRegistry.mu.RUnlock()
	return defaultChainRegistry.chains[id]
}

// ListChainIds returns every chain id currently loaded. Used by the admin
// UI to populate the chain picker on the campaign form.
func ListChainIds() []string {
	defaultChainRegistry.mu.RLock()
	defer defaultChainRegistry.mu.RUnlock()
	ids := make([]string, 0, len(defaultChainRegistry.chains))
	for id := range defaultChainRegistry.chains {
		ids = append(ids, id)
	}
	return ids
}

// resetRegistryForTests empties the registry. Only called from tests.
func resetRegistryForTests() {
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains = map[string]*AttackChain{}
	defaultChainRegistry.mu.Unlock()
}

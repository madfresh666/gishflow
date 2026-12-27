package models

// chain_bundle.go — export / import a thesis-shareable bundle of
// chains + policy + attack profile as one self-describing JSON
// document. Format:
//
//   {
//     "version": 1,
//     "exported_at": "2026-12-28T...",
//     "chains":   [...],
//     "policy":   {...},
//     "profile":  {...}
//   }
//
// Why a single document instead of a zip: the whole corpus of
// thesis artifacts is small (dozens of chains, one policy, one
// profile). A JSON bundle is diff-friendly, trivially curl-able,
// and avoids the review friction of a binary attachment. Zip
// support can be added later without breaking this format.

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// BundleVersion is the current schema version. Bump this when the
// shape of ChainBundle changes in a way older consumers would
// misread. Loaders refuse unknown versions.
const BundleVersion = 1

// ChainBundle is the exportable document.
type ChainBundle struct {
	Version    int            `json:"version"`
	ExportedAt time.Time      `json:"exported_at"`
	Chains     []*AttackChain `json:"chains"`
	Policy     *Policy        `json:"policy,omitempty"`
	Profile    *AttackProfile `json:"profile,omitempty"`
}

// BuildChainBundle snapshots the in-memory chain registry + the
// active policy + the named attack profile into one bundle.
// Callers pass the profile name (optional) so the bundle can be
// associated with a target coverage spec.
func BuildChainBundle(profileName string) (*ChainBundle, error) {
	bundle := &ChainBundle{
		Version:    BundleVersion,
		ExportedAt: time.Now().UTC(),
	}
	// Copy every chain from the registry.
	ids := ListChainIds()
	for _, id := range ids {
		c := GetChain(id)
		if c == nil {
			continue
		}
		// The bundle's chain list is a defensive copy — the
		// registry hands out shared pointers, but we never want
		// an import to mutate the exporter's live chains.
		b, err := json.Marshal(c)
		if err != nil {
			return nil, fmt.Errorf("chain_bundle: marshal %s: %w", id, err)
		}
		parsed, err := ParseChainJSON(b)
		if err != nil {
			return nil, fmt.Errorf("chain_bundle: re-parse %s: %w", id, err)
		}
		bundle.Chains = append(bundle.Chains, parsed)
	}
	// Policy (active one, if any).
	bundle.Policy = GetActivePolicy()
	// Profile is optional — a bundle without one can still carry
	// chains, which is useful for sharing just the simulations.
	if profileName != "" {
		p, err := LoadBundledAttackProfile(profileName)
		if err == nil {
			bundle.Profile = p
		}
	}
	return bundle, nil
}

// ParseChainBundle decodes and validates a bundle. Does NOT mutate
// the registry — the caller decides whether to apply it with
// ApplyChainBundle after reviewing the diff.
func ParseChainBundle(data []byte) (*ChainBundle, error) {
	b := &ChainBundle{}
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("chain_bundle: parse: %w", err)
	}
	if b.Version != BundleVersion {
		return nil, fmt.Errorf("chain_bundle: unsupported version %d (want %d)", b.Version, BundleVersion)
	}
	if len(b.Chains) == 0 && b.Policy == nil && b.Profile == nil {
		return nil, errors.New("chain_bundle: empty bundle")
	}
	// Validate every chain through the DSL validator before we
	// consider the bundle importable. A thesis reviewer should
	// never accept an un-validated chain.
	for _, c := range b.Chains {
		if err := c.Validate(); err != nil {
			return nil, fmt.Errorf("chain_bundle: chain %q invalid: %w", c.Id, err)
		}
	}
	if b.Policy != nil {
		if err := b.Policy.Validate(); err != nil {
			return nil, fmt.Errorf("chain_bundle: policy invalid: %w", err)
		}
	}
	return b, nil
}

// ApplyChainBundle merges the bundle into the live registry +
// policy slot. By design does NOT delete any existing chains; a
// bundle importer who wants a clean slate should reset the
// registry themselves first. Returns the list of applied chain
// ids so the admin UI can confirm the import.
func ApplyChainBundle(b *ChainBundle) ([]string, error) {
	if b == nil {
		return nil, errors.New("chain_bundle: nil bundle")
	}
	applied := make([]string, 0, len(b.Chains))
	// Snapshot current registry, overlay, swap. We can't call
	// LoadChainsFromDir because the bundle isn't on disk; instead
	// we use the same atomic-swap pattern.
	existing := map[string]*AttackChain{}
	for _, id := range ListChainIds() {
		if c := GetChain(id); c != nil {
			existing[id] = c
		}
	}
	for _, c := range b.Chains {
		existing[c.Id] = c
		applied = append(applied, c.Id)
	}
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains = existing
	defaultChainRegistry.mu.Unlock()

	if b.Policy != nil {
		SetActivePolicy(b.Policy)
	}
	// Profile is not mutated on apply — profiles live on disk,
	// the import step surfaces it for review but a trainer who
	// wants to replace the default profile does it via the file
	// system. This keeps "I imported a bundle and it changed my
	// evaluation targets" out of the surprise-factor list.
	return applied, nil
}

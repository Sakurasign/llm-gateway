package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed pricing.json
var officialCatalog []byte

var modelSnapshotSuffix = regexp.MustCompile(`-(?:20\d{2}-\d{2}-\d{2}|20\d{6})(?:-v\d+:\d+)?$`)

type pricingTier struct {
	limit *int64
	price Pricing
}

func loadPriceCatalog() (map[string]Pricing, error) {
	var catalog struct {
		Sources map[string]string `json:"sources"`
		Models  map[string]struct {
			Source string `json:"source"`
			Tiers  []struct {
				Limit  *int64 `json:"inputTokensLte"`
				Input  string `json:"input"`
				Output string `json:"output"`
				Read   string `json:"cacheRead"`
				Write  string `json:"cacheWrite"`
			} `json:"tiers"`
		} `json:"models"`
	}
	if err := json.Unmarshal(officialCatalog, &catalog); err != nil {
		return nil, err
	}
	prices := make(map[string]Pricing, len(catalog.Models))
	for name, model := range catalog.Models {
		if !strings.HasPrefix(catalog.Sources[model.Source], "https://") || len(model.Tiers) == 0 {
			return nil, fmt.Errorf("invalid official price for %s", name)
		}
		rule := Pricing{Model: name, source: catalog.Sources[model.Source]}
		for _, tier := range model.Tiers {
			values := [4]int64{}
			for i, raw := range []string{tier.Input, tier.Output, tier.Read, tier.Write} {
				micro, err := ParseUSDToMicro(raw)
				if err != nil {
					return nil, fmt.Errorf("invalid rate for %s: %w", name, err)
				}
				values[i] = micro
			}
			rule.tiers = append(rule.tiers, pricingTier{limit: tier.Limit, price: Pricing{Model: name,
				InputMicroPer1M: values[0], OutputMicroPer1M: values[1], CacheReadMicroPer1M: values[2], CacheWriteMicroPer1M: values[3]}})
		}
		prices[name] = rule
	}
	return prices, nil
}

func isFreeUnpricedProtocol(protocol string) bool {
	return protocol == workBuddyProtocol
}

func (s *Store) GetPricing(upstreamModel string) (Pricing, error) {
	name := strings.ToLower(strings.TrimSpace(upstreamModel))
	// Prefer an exact regional rate before falling back to the shared catalog.
	if price, ok := s.prices[name]; ok {
		return price, nil
	}
	name = strings.TrimPrefix(strings.TrimPrefix(name, "cn:"), "global:")
	if price, ok := s.prices[name]; ok {
		return price, nil
	}
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	if price, ok := s.prices[name]; ok {
		return price, nil
	}
	if price, ok := s.prices[modelSnapshotSuffix.ReplaceAllString(name, "")]; ok {
		return price, nil
	}
	return Pricing{}, ErrNotFound
}

// GetPricingForChannel resolves pricing for a channel, falling back to the baseline Codex
// subscription rate when an admin explicitly selects a newly-released upstream Codex model
// that has not yet been added to pricing.json.
func (s *Store) GetPricingForChannel(protocol, upstreamModel string) (Pricing, error) {
	if price, err := s.GetPricing(upstreamModel); err == nil {
		return price, nil
	}
	if protocol == codexProtocol {
		for _, fallback := range []string{"gpt-5", "gpt-5.4", "gpt-4o-mini"} {
			if price, err := s.GetPricing(fallback); err == nil {
				price.Model = upstreamModel
				return price, nil
			}
		}
	}
	return Pricing{}, ErrNotFound
}

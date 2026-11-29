package stormbird_test

import (
	"context"
	"errors"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/abtest"
	"github.com/sagernet/sing-box/extension/stormbird/tiersticky"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	SJSON "github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
)

func TestUpstreamConfigCompatibilityAndAdditiveParsing(t *testing.T) {
	ctx := include.Context(context.Background())

	legacyJSON := `{
		"log": {"level": "error"},
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
			{"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"], "default": "direct"},
			{"type": "urltest", "tag": "probe", "outbounds": ["direct"]}
		]
	}`
	legacyOpts, err := SJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(legacyJSON))
	if err != nil {
		t.Fatalf("legacy upstream config failed to parse: %v", err)
	}
	b1, err := box.New(box.Options{Context: ctx, Options: legacyOpts})
	if err != nil {
		t.Fatalf("legacy upstream box.New failed: %v", err)
	}
	_ = b1.Close()

	nativeJSON := `{
		"log": {"level": "error"},
		"dns": {
			"servers": [
				{
					"type": "https_failover",
					"tag": "dns-public",
					"trust_class": "public",
					"endpoints": [
						{"server": "1.1.1.1", "server_port": 443, "path": "/dns-query"},
						{"server": "8.8.8.8", "server_port": 443, "path": "/dns-query"}
					]
				}
			]
		},
		"outbounds": [
			{"type": "direct", "tag": "leaf-a"},
			{"type": "direct", "tag": "leaf-b"},
			{
				"type": "tier_sticky",
				"tag": "proxy",
				"outbounds": ["leaf-a", "leaf-b"],
				"tiers": {"leaf-a": 0, "leaf-b": 0},
				"failure_domains": {
					"leaf-a": {"entry": "e1", "exit": "ovh", "carrier": "cn2"},
					"leaf-b": {"entry": "e2", "exit": "ovh", "carrier": "cn2"}
				},
				"dispatch_mode": "p2c_weighted",
				"destination_stickiness": "1m",
				"stagger_race": {"enabled": true, "min_delay": "150ms", "max_delay": "300ms"}
			}
		]
	}`
	nativeOpts, err := SJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(nativeJSON))
	if err != nil {
		t.Fatalf("additive native config failed to parse: %v", err)
	}
	b2, err := box.New(box.Options{Context: ctx, Options: nativeOpts})
	if err != nil {
		t.Fatalf("additive native box.New failed: %v", err)
	}
	_ = b2.Close()
}

func TestNestedABTestPropagatesExitPinnedUnavailable(t *testing.T) {
	ctx := include.Context(context.Background())
	cfgJSON := `{
		"log": {"level": "error"},
		"outbounds": [
			{"type": "block", "tag": "ovh-dead-a"},
			{"type": "direct", "tag": "bare-fallback"},
			{
				"type": "tier_sticky",
				"tag": "proxy-ovh-strict",
				"outbounds": ["ovh-dead-a", "bare-fallback"],
				"tiers": {"ovh-dead-a": 0, "bare-fallback": 3},
				"failure_domains": {
					"ovh-dead-a": {"entry": "jms-a", "exit": "ovh"},
					"bare-fallback": {"entry": "v1", "exit": ""}
				},
				"required_exit": "ovh",
				"allow_exit_degradation": false,
				"failover": {"failure_limit": 1}
			},
			{
				"type": "ab_test",
				"tag": "proxy-ab-strict",
				"experiment_id": "strict-exp",
				"control_arm": "control",
				"arms": [
					{"name": "control", "outbound": "proxy-ovh-strict", "weight": 100},
					{"name": "treatment", "outbound": "bare-fallback", "weight": 0}
				]
			}
		]
	}`
	opts, err := SJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(cfgJSON))
	if err != nil {
		t.Fatalf("unmarshal strict config: %v", err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := b.Start(); err != nil {
		t.Fatalf("box.Start: %v", err)
	}
	defer b.Close()

	abOut, ok := b.Outbound().Outbound("proxy-ab-strict")
	if !ok {
		t.Fatalf("missing proxy-ab-strict")
	}
	abGrp := abOut.(*abtest.Group)
	tsOut, ok := b.Outbound().Outbound("proxy-ovh-strict")
	if !ok {
		t.Fatalf("missing proxy-ovh-strict")
	}
	tsGrp := tsOut.(*tiersticky.Group)

	// Force ovh-dead-a to fail TCP dial via block outbound (block returns an error on DialContext).
	m, rel, err := abGrp.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"})
	if err != nil {
		t.Fatalf("initial SelectForRoute: %v", err)
	}
	if _, derr := m.DialContext(context.Background(), N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"}.Destination); derr == nil {
		t.Fatalf("expected block outbound dial to fail")
	}
	rel()

	// Next route through nested ab_test MUST return ErrExitPinnedUnavailable (never bare-fallback).
	if _, _, err := abGrp.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"}); !errors.Is(err, tiersticky.ErrExitPinnedUnavailable) {
		t.Fatalf("expected nested ab_test to propagate ErrExitPinnedUnavailable, got %v", err)
	}
	if tsGrp.Snapshot().ExitPinnedUnavailable == 0 {
		t.Fatalf("expected ExitPinnedUnavailable > 0 on wrapped tier_sticky group")
	}
}

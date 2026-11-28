package stormbird_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	SJSON "github.com/sagernet/sing/common/json"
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

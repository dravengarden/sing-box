package tiersticky

import (
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
	"github.com/sagernet/sing/common/json/badoption"
)

const TypeTierSticky = "tier_sticky"

// FailureDomainOptions tags a candidate leaf with its shared infrastructure
// domains so failover avoids correlated cascades and respects exit-IP contracts.
type FailureDomainOptions struct {
	Entry    string `json:"entry,omitempty"`
	Exit     string `json:"exit,omitempty"`
	Carrier  string `json:"carrier,omitempty"`
	Resolver string `json:"resolver,omitempty"`
}

// StaggerRaceOptions configures payload-free dial racing strictly within the
// same tier and exit_domain. Never races after any application bytes are written.
type StaggerRaceOptions struct {
	Enabled     bool               `json:"enabled,omitempty"`
	MinDelay    badoption.Duration `json:"min_delay,omitempty"`
	MaxDelay    badoption.Duration `json:"max_delay,omitempty"`
	BudgetRatio float64            `json:"budget_ratio,omitempty"`
}

// ProbeOptions configures lightweight neutral health probes and idle pausing.
type ProbeOptions struct {
	URL              string             `json:"url,omitempty"`
	Interval         badoption.Duration `json:"interval,omitempty"`
	FullRankInterval badoption.Duration `json:"full_rank_interval,omitempty"`
	Timeout          badoption.Duration `json:"timeout,omitempty"`
	IdleTimeout      badoption.Duration `json:"idle_timeout,omitempty"`
	LazyTiers        bool               `json:"lazy_tiers,omitempty"`
	Owner            string             `json:"owner,omitempty"`
}

// FailoverOptions configures attribution-aware scoring, ejection, and anti-storm bounds.
type FailoverOptions struct {
	EWMAAlpha           float64            `json:"ewma_alpha,omitempty"`
	TierPenalty         float64            `json:"tier_penalty,omitempty"`
	SwitchThreshold     float64            `json:"switch_threshold,omitempty"`
	QualityWindow       int                `json:"quality_window,omitempty"`
	FailureLimit        int                `json:"failure_limit,omitempty"`
	FailureWindow       badoption.Duration `json:"failure_window,omitempty"`
	BaseEjection        badoption.Duration `json:"base_ejection,omitempty"`
	MaxEjection         badoption.Duration `json:"max_ejection,omitempty"`
	Cooldown            badoption.Duration `json:"cooldown,omitempty"`
	PassiveConfirmHosts int                `json:"passive_confirm_hosts,omitempty"`
	CommonModeThreshold int                `json:"common_mode_threshold,omitempty"`
	ThroughputFloorKbps float64            `json:"throughput_floor_kbps,omitempty"`
	StandbyCount        int                `json:"standby_count,omitempty"`
}

// TelemetryOptions configures optional local telemetry for continuous AI-driven
// observability & tuning. With OTLP it goes to the collector of the host, and Dir
// and MaxBytes are those of the spool. Without it, Dir has Clio-compatible (LogFs /
// record-v1) auto-rotating files.
type TelemetryOptions struct {
	Dir               string             `json:"dir,omitempty"`
	Retain            badoption.Duration `json:"retain,omitempty"`
	RotateInterval    badoption.Duration `json:"rotate_interval,omitempty"`
	SegmentBytes      uint64             `json:"segment_bytes,omitempty"`
	MaxBytes          uint64             `json:"max_bytes,omitempty"`
	ZstdLevel         int                `json:"zstd_level,omitempty"`
	RollupInterval    badoption.Duration `json:"rollup_interval,omitempty"`
	SampleRate        float64            `json:"sample_rate,omitempty"`
	SlowTTFBThreshold badoption.Duration `json:"slow_ttfb_threshold,omitempty"`
	ElephantBytes     int64              `json:"elephant_bytes,omitempty"`
	MaxBytesPerSec    uint64             `json:"max_bytes_per_sec,omitempty"`
	MaxRecordsPerSec  uint64             `json:"max_records_per_sec,omitempty"`

	OTLP *telemetry.OTLPOptions `json:"otlp,omitempty"`
}

// Equal compares by value, which == does not do for OTLP.
func (o TelemetryOptions) Equal(other TelemetryOptions) bool {
	same := telemetry.EqualOTLP(o.OTLP, other.OTLP)
	o.OTLP, other.OTLP = nil, nil
	return same && o == other
}

// Options is the additive JSON configuration for the "tier_sticky" outbound group.
// Fail-closed is a non-configurable engine invariant and cannot be disabled.
type Options struct {
	Outbounds                 []string                        `json:"outbounds"`
	Default                   string                          `json:"default,omitempty"`
	Tiers                     map[string]int                  `json:"tiers,omitempty"`
	FailureDomains            map[string]FailureDomainOptions `json:"failure_domains,omitempty"`
	DispatchMode              string                          `json:"dispatch_mode,omitempty"` // "sticky" (default) or "p2c_weighted"
	DestinationStickiness     badoption.Duration              `json:"destination_stickiness,omitempty"`
	StickySpillConcurrency    int                             `json:"sticky_spill_concurrency,omitempty"`
	StrictTiers               *bool                           `json:"strict_tiers,omitempty"`
	AllowExitDegradation      *bool                           `json:"allow_exit_degradation,omitempty"`
	RequiredExit              string                          `json:"required_exit,omitempty"`
	InterruptExistConnections bool                            `json:"interrupt_exist_connections,omitempty"`
	StaggerRace               StaggerRaceOptions              `json:"stagger_race,omitempty"`
	Probe                     ProbeOptions                    `json:"probe,omitempty"`
	Failover                  FailoverOptions                 `json:"failover,omitempty"`
	Telemetry                 TelemetryOptions                `json:"telemetry,omitempty"`
}

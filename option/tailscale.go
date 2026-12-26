package option

import (
	"net/netip"
	"net/url"
	"reflect"

	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

type TailscaleEndpointOptions struct {
	DialerOptions
	StateDirectory             string                     `json:"state_directory,omitempty"`
	AuthKey                    string                     `json:"auth_key,omitempty"`
	ControlURL                 string                     `json:"control_url,omitempty"`
	Ephemeral                  bool                       `json:"ephemeral,omitempty"`
	Hostname                   string                     `json:"hostname,omitempty"`
	AcceptRoutes               bool                       `json:"accept_routes,omitempty"`
	ExitNode                   string                     `json:"exit_node,omitempty"`
	ExitNodeAllowLANAccess     bool                       `json:"exit_node_allow_lan_access,omitempty"`
	AdvertiseRoutes            []netip.Prefix             `json:"advertise_routes,omitempty"`
	AdvertiseExitNode          bool                       `json:"advertise_exit_node,omitempty"`
	AdvertiseTags              badoption.Listable[string] `json:"advertise_tags,omitempty"`
	ListenPort                 uint16                     `json:"listen_port,omitempty"`
	RelayServerPort            *uint16                    `json:"relay_server_port,omitempty"`
	RelayServerStaticEndpoints []netip.AddrPort           `json:"relay_server_static_endpoints,omitempty"`
	SystemInterface            bool                       `json:"system_interface,omitempty"`
	SystemInterfaceName        string                     `json:"system_interface_name,omitempty"`
	SystemInterfaceMTU         uint32                     `json:"system_interface_mtu,omitempty"`
	UDPTimeout                 UDPTimeoutCompat           `json:"udp_timeout,omitempty"`
	SSHServer                  *TailscaleSSHServerOptions `json:"ssh_server,omitempty"`
	TaildropDirectory          string                     `json:"taildrop_directory,omitempty"`
	CFTailnet                  *TailscaleCFTailnetOptions `json:"cf_tailnet,omitempty"`
}

// TailscaleCFTailnetOptions configures opt-in Cloudflare stormbird-tailnet
// integration (chg-y2eyh0). When omitted or mode == "legacy_only", legacy
// Headscale and TCP/TLS DERP behavior is preserved unchanged.
type TailscaleCFTailnetOptions struct {
	// For embedders that supply peer paths through their own transport hook.
	ManagedPeerDERPRegions map[string][]int `json:"-"`
	PeerDERPRegions        map[string][]int `json:"peer_derp_regions,omitempty"`
	HomeDERPRegions        []int            `json:"home_derp_regions,omitempty"`

	Mode                    string                   `json:"mode,omitempty"`
	ControlURL              string                   `json:"control_url,omitempty"`
	AuthorityPublicKeyHex   string                   `json:"authority_public_key_hex,omitempty"`
	OfflineRootPublicKeyHex string                   `json:"offline_root_public_key_hex,omitempty"`
	DeviceCertPath          string                   `json:"device_cert_path,omitempty"`
	DeviceCert              json.RawMessage          `json:"device_cert,omitempty"`
	CreateMachineKey        bool                     `json:"create_machine_key,omitempty"`
	MachineKeyPath          string                   `json:"machine_key_path,omitempty"`
	KeepaliveIntervalSecs   uint32                   `json:"keepalive_interval_secs,omitempty"`
	KeepaliveTimeoutSecs    uint32                   `json:"keepalive_timeout_secs,omitempty"`
	CFDerpRegions           []TailscaleCFDerpRegion  `json:"cf_derp_regions,omitempty"`
	MonotonicStorePath      string                   `json:"monotonic_store_path,omitempty"`
	TelemetryLogPath        string                   `json:"telemetry_log_path,omitempty"`
	QuotaShedCooldownSecs   uint32                   `json:"quota_shed_cooldown_secs,omitempty"`
	Watchdog                *TailscaleCFWatchdogOpts `json:"watchdog,omitempty"`

	// While awaiting enrollment, preferred_by claims this DNS suffix and
	// these ranges (default: CGNAT and the standard Tailscale ULA range).
	MagicDNSSuffix  string         `json:"magic_dns_suffix,omitempty"`
	OverlayPrefixes []netip.Prefix `json:"overlay_prefixes,omitempty"`

	Recovery *TailscaleCFRecoveryOptions `json:"recovery,omitempty"`
}

// TailscaleCFRecoveryOptions enables recovery only for cf_primary. All nodes
// pin Hawk's stable device ID and port. Only Hawk sets the two directories.
// ControlSocket is optional on each node and restricted to the daemon UID.
type TailscaleCFRecoveryOptions struct {
	HawkID         string `json:"hawk_id"`
	Port           uint16 `json:"port"`
	MirrorDir      string `json:"mirror_dir,omitempty"`
	PublicationDir string `json:"publication_dir,omitempty"`
	ControlSocket  string `json:"control_socket,omitempty"`
}

type TailscaleCFDerpRegion struct {
	RegionID int    `json:"region_id"`
	WSURL    string `json:"ws_url"`
}

type TailscaleCFWatchdogOpts struct {
	MaxConsecutiveFailures  int    `json:"max_consecutive_failures,omitempty"`
	MaxDerpProbeRTTMs       int64  `json:"max_derp_probe_rtt_ms,omitempty"`
	MaxQuotaShedsPerWindow  int    `json:"max_quota_sheds_per_window,omitempty"`
	RollbackCooldownSecs    uint32 `json:"rollback_cooldown_secs,omitempty"`
	ProbeIntervalSecs       uint32 `json:"probe_interval_secs,omitempty"`
	RemoteProbeIntervalSecs uint32 `json:"remote_probe_interval_secs,omitempty"`
	ReceiptPath             string `json:"receipt_path,omitempty"`
}

type _TailscaleSSHServerOptions struct {
	Enabled           bool `json:"enabled,omitempty"`
	DisablePTY        bool `json:"disable_pty,omitempty"`
	DisableSFTP       bool `json:"disable_sftp,omitempty"`
	DisableForwarding bool `json:"disable_forwarding,omitempty"`
}

type TailscaleSSHServerOptions _TailscaleSSHServerOptions

func (o TailscaleSSHServerOptions) MarshalJSON() ([]byte, error) {
	if !o.DisablePTY && !o.DisableSFTP && !o.DisableForwarding {
		return json.Marshal(o.Enabled)
	}
	return json.Marshal(_TailscaleSSHServerOptions(o))
}

func (o *TailscaleSSHServerOptions) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, &o.Enabled)
	if err == nil {
		return nil
	}
	return json.UnmarshalDisallowUnknownFields(bytes, (*_TailscaleSSHServerOptions)(o))
}

func (o TailscaleSSHServerOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	objectForm := schema.StrictObject()
	err := builder.FlattenStruct(objectForm, reflect.TypeFor[TailscaleSSHServerOptions]())
	if err != nil {
		return nil, err
	}
	return schema.AnyOf(schema.BooleanNode(), objectForm), nil
}

type TailscaleDNSServerOptions struct {
	Endpoint               string `json:"endpoint,omitempty"`
	AcceptDefaultResolvers bool   `json:"accept_default_resolvers,omitempty"`
	AcceptSearchDomain     bool   `json:"accept_search_domain,omitempty"`
}

type TailscaleCertificateProviderOptions struct {
	Endpoint string `json:"endpoint,omitempty"`
}

type DERPServiceOptions struct {
	ListenOptions
	InboundTLSOptionsContainer
	ConfigPath           string                                          `json:"config_path,omitempty"`
	VerifyClientEndpoint badoption.Listable[string]                      `json:"verify_client_endpoint,omitempty"`
	VerifyClientURL      badoption.Listable[*DERPVerifyClientURLOptions] `json:"verify_client_url,omitempty"`
	Home                 string                                          `json:"home,omitempty"`
	MeshWith             badoption.Listable[*DERPMeshOptions]            `json:"mesh_with,omitempty"`
	MeshPSK              string                                          `json:"mesh_psk,omitempty"`
	MeshPSKFile          string                                          `json:"mesh_psk_file,omitempty"`
	STUN                 *DERPSTUNListenOptions                          `json:"stun,omitempty"`
}

type _DERPVerifyClientURLBase struct {
	URL string `json:"url,omitempty"`
}

type _DERPVerifyClientURLOptions struct {
	_DERPVerifyClientURLBase
	HTTPClientOptions
}

type DERPVerifyClientURLOptions _DERPVerifyClientURLOptions

func (d DERPVerifyClientURLOptions) ServerIsDomain() bool {
	verifyURL, err := url.Parse(d.URL)
	if err != nil {
		return false
	}
	return M.ParseSocksaddr(verifyURL.Hostname()).IsDomain()
}

func (d DERPVerifyClientURLOptions) MarshalJSON() ([]byte, error) {
	if d.URL != "" && d.HTTPClientOptions.IsEmpty() {
		return json.Marshal(d.URL)
	}
	return badjson.MarshallObjects(d._DERPVerifyClientURLBase, HTTPClient(d.HTTPClientOptions))
}

func (d *DERPVerifyClientURLOptions) UnmarshalJSON(bytes []byte) error {
	var stringValue string
	err := json.Unmarshal(bytes, &stringValue)
	if err == nil {
		*d = DERPVerifyClientURLOptions{
			_DERPVerifyClientURLBase: _DERPVerifyClientURLBase{URL: stringValue},
		}
		return nil
	}
	err = json.Unmarshal(bytes, &d._DERPVerifyClientURLBase)
	if err != nil {
		return err
	}
	var client HTTPClient
	err = badjson.UnmarshallExcluded(bytes, &d._DERPVerifyClientURLBase, &client)
	if err != nil {
		return err
	}
	d.HTTPClientOptions = HTTPClientOptions(client)
	return nil
}

func (d DERPVerifyClientURLOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	objectForm, err := describeHTTPClientObject(builder)
	if err != nil {
		return nil, err
	}
	objectForm.Properties.Put("url", schema.StringNode())
	return schema.AnyOf(schema.StringNode(), objectForm), nil
}

type DERPMeshOptions struct {
	ServerOptions
	Host string `json:"host,omitempty"`
	OutboundTLSOptionsContainer
	DialerOptions
}

type _DERPSTUNListenOptions struct {
	Enabled bool `json:"enabled,omitempty"`
	ListenOptions
}

type DERPSTUNListenOptions _DERPSTUNListenOptions

func (d DERPSTUNListenOptions) MarshalJSON() ([]byte, error) {
	if d.Enabled && d.ListenPort != 0 && d.ListenOptions == (ListenOptions{ListenPort: d.ListenPort}) {
		return json.Marshal(d.ListenPort)
	}
	return json.Marshal(_DERPSTUNListenOptions(d))
}

func (d *DERPSTUNListenOptions) UnmarshalJSON(bytes []byte) error {
	var portValue uint16
	err := json.Unmarshal(bytes, &portValue)
	if err == nil {
		d.Enabled = true
		d.ListenPort = portValue
		return nil
	}
	return json.Unmarshal(bytes, (*_DERPSTUNListenOptions)(d))
}

func (d DERPSTUNListenOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	objectForm := schema.StrictObject()
	err := builder.FlattenStruct(objectForm, reflect.TypeFor[DERPSTUNListenOptions]())
	if err != nil {
		return nil, err
	}
	return schema.AnyOf(schema.UnsignedNode(16), objectForm), nil
}

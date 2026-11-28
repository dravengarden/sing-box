package stormbird

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	singdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/extension/stormbird/abtest"
	"github.com/sagernet/sing-box/extension/stormbird/dohfailover"
	"github.com/sagernet/sing-box/extension/stormbird/tiersticky"
)

func RegisterOutbounds(registry *outbound.Registry) {
	tiersticky.Register(registry)
	abtest.Register(registry)
}

func RegisterDNSTransports(registry *singdns.TransportRegistry) {
	dohfailover.Register(registry)
}

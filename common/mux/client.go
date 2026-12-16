package mux

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-mux"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Client struct {
	*mux.Client
	carriers *tcpinfo.CarrierPool
	// h2mux TCP streams replay across a server's graceful GOAWAY and, with
	// guard, a stalled carrier.
	replayH2Mux bool
	guard       *carrierGuard
}

func NewClientWithOptions(dialer N.Dialer, logger logger.Logger, options option.OutboundMultiplexOptions) (*Client, error) {
	if !options.Enabled {
		return nil, nil
	}
	var brutalOptions mux.BrutalOptions
	if options.Brutal != nil && options.Brutal.Enabled {
		brutalOptions = mux.BrutalOptions{
			Enabled:    true,
			SendBPS:    uint64(options.Brutal.UpMbps * C.MbpsToBps),
			ReceiveBPS: uint64(options.Brutal.DownMbps * C.MbpsToBps),
		}
		if brutalOptions.SendBPS < mux.BrutalMinSpeedBPS {
			return nil, E.New("brutal: invalid upload speed")
		}
		if brutalOptions.ReceiveBPS < mux.BrutalMinSpeedBPS {
			return nil, E.New("brutal: invalid download speed")
		}
	}
	carriers := tcpinfo.NewCarrierPool()
	inner, err := mux.NewClient(mux.Options{
		Dialer:         &clientDialer{Dialer: dialer, carriers: carriers, trackProgress: options.Protocol == "h2mux"},
		Logger:         logger,
		Protocol:       options.Protocol,
		MaxConnections: options.MaxConnections,
		MinStreams:     options.MinStreams,
		MaxStreams:     options.MaxStreams,
		Padding:        options.Padding,
		Brutal:         brutalOptions,
	})
	if err != nil {
		return nil, err
	}
	client := &Client{Client: inner, carriers: carriers, replayH2Mux: options.Protocol == "h2mux"}
	if client.replayH2Mux {
		client.guard = newCarrierGuard(inner, logger)
	}
	return client, nil
}

func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !c.replayH2Mux || N.NetworkName(network) != N.NetworkTCP {
		return c.Client.DialContext(ctx, network, destination)
	}
	return dialReplayable(ctx, c.guard, func(ctx context.Context) (net.Conn, error) {
		c.guard.wait(ctx)
		return c.Client.DialContext(ctx, network, destination)
	})
}

// Reset also closes retired carriers, which have left the sing-mux pool.
func (c *Client) Reset() {
	if c == nil {
		return
	}
	if c.guard != nil {
		c.guard.Reset()
	}
	c.Client.Reset()
}

func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	if c.guard != nil {
		c.guard.Close()
	}
	c.carriers.Clear()
	return c.Client.Close()
}

func (c *Client) CarrierTCPInfo() (tcpinfo.Snapshot, int) {
	if c == nil || c.carriers == nil {
		return tcpinfo.Snapshot{}, 0
	}
	return c.carriers.Sample()
}

// CarrierTotals reports cumulative kernel counters across the client's
// physical carriers, including closed ones.
func (c *Client) CarrierTotals() tcpinfo.Totals {
	if c == nil || c.carriers == nil {
		return tcpinfo.Totals{}
	}
	return c.carriers.Totals()
}

func (c *Client) ActiveCarrierCount() int {
	if c == nil || c.carriers == nil {
		return 0
	}
	return c.carriers.ActiveCount()
}

func (c *Client) ActiveCarrierRemoteIPs() []netip.Addr {
	if c == nil || c.carriers == nil {
		return nil
	}
	return c.carriers.ActiveRemoteIPs()
}

type clientDialer struct {
	N.Dialer
	carriers      *tcpinfo.CarrierPool
	trackProgress bool
}

func (d *clientDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	dialCtx := tcpinfo.ContextWithCarrierPool(adapter.ContextForMultiplexSession(ctx), d.carriers)
	conn, err := d.Dialer.DialContext(dialCtx, network, destination)
	if err != nil {
		return nil, err
	}
	conn = d.carriers.Track(conn)
	if d.trackProgress {
		conn = &progressConn{Conn: conn}
	}
	return conn, nil
}

func (d *clientDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.Dialer.ListenPacket(adapter.ContextForMultiplexSession(ctx), destination)
}

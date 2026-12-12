package mux

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The h2mux server's idle timeout in sing-mux, after which it sends a
// graceful GOAWAY.
const serverIdleTimeout = 30 * time.Second

// lateWrites delays every server-to-client write, modelling the cross-border
// path's one-way latency, so a stream opened just after the server's idle
// GOAWAY reaches the server before the GOAWAY reaches the client.
type lateWrites struct {
	net.Conn
	delay time.Duration
}

func (c *lateWrites) Write(b []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Write(b)
}

type echoHandler struct{}

func (echoHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	_, err := io.Copy(conn, conn)
	_ = conn.Close()
	return err
}

func (echoHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	return conn.Close()
}

func startServer(t *testing.T) string {
	t.Helper()
	return startServerWithDelay(t, 500*time.Millisecond)
}

func startServerWithDelay(t *testing.T, delay time.Duration) string {
	t.Helper()
	service, err := mux.NewService(mux.ServiceOptions{
		Handler:          echoHandler{},
		Logger:           logger.NOP(),
		NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx },
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = service.NewConnection(context.Background(), &lateWrites{Conn: conn, delay: delay}, M.Metadata{})
			}()
		}
	}()
	return listener.Addr().String()
}

type tcpDialer struct{ address string }

func (d tcpDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.address)
}

func (d tcpDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

// roundTrip opens one stream, sends a message and reads its echo.
func roundTrip(ctx context.Context, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) error {
	conn, err := dial(ctx, N.NetworkTCP, M.ParseSocksaddr("echo.example.test:80"))
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("hello")); err != nil {
		return err
	}
	reply := make([]byte, 5)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != "hello" {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// openAfterIdleGoaway uses a session once, lets the server's idle timer fire,
// then opens a stream while the delayed GOAWAY is still in flight.
func openAfterIdleGoaway(t *testing.T, client *Client, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) error {
	t.Helper()
	ctx := context.Background()
	if err := roundTrip(ctx, dial); err != nil {
		t.Fatalf("warm-up stream: %v", err)
	}
	time.Sleep(serverIdleTimeout + 200*time.Millisecond)
	return roundTrip(ctx, dial)
}

func newTestClient(t *testing.T, address string) *Client {
	t.Helper()
	client, err := NewClientWithOptions(tcpDialer{address: address}, nil, option.OutboundMultiplexOptions{
		Enabled:        true,
		Protocol:       "h2mux",
		MaxConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestH2MuxStreamSurvivesIdleGoawayRace(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the h2mux server idle timeout twice")
	}
	address := startServer(t)

	// Negative control: the bare sing-mux client loses the race.
	bare := newTestClient(t, address)
	err := openAfterIdleGoaway(t, bare, bare.Client.DialContext)
	if err == nil || !strings.Contains(err.Error(), "graceful shutdown GOAWAY") {
		t.Fatalf("expected the unreplayed stream to be refused by GOAWAY, got %v", err)
	}

	replaying := newTestClient(t, address)
	if err = openAfterIdleGoaway(t, replaying, replaying.DialContext); err != nil {
		t.Fatalf("replayed stream: %v", err)
	}
}

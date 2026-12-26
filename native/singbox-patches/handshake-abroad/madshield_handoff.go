//go:build with_quic

package http

// MadShield: "handshake from abroad" for the experimental MASQUE core.
//
// With MADSHIELD_HANDSHAKE_RELAY=127.0.0.1:port set, the QUIC handshake and the CONNECT request are sent to a local
// relay instead of the server. The app's relay carries them through another route (a proxy or a NAT64 gateway abroad),
// so the server sees them arrive from there. Once the server has accepted the tunnel, the connection migrates to an
// ordinary socket of this line (RFC 9000 connection migration) and the relay is no longer used. After the move nothing
// sits between the connection and its socket, so it costs nothing per packet.

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	madshieldRelayEnv = "MADSHIELD_HANDSHAKE_RELAY"
	// The other route carries UDP inside a tunnel of 1280-byte packets: the smallest QUIC packet size fits it.
	madshieldRelayPacketSize = 1200
	// The relay has to build its route before the first packet gets anywhere.
	madshieldHandshakeWait = 20 * time.Second
	madshieldMoveWait      = 8 * time.Second
	// Migration needs connection IDs on both sides, on the old socket and on the new one.
	madshieldConnIDLength = 4
)

func madshieldRelay() string {
	return os.Getenv(madshieldRelayEnv)
}

// The socket to the relay, under the server's address: that is the address the connection keeps after it has moved.
type madshieldRelayConn struct {
	net.Conn
	server net.Addr
}

func (c madshieldRelayConn) RemoteAddr() net.Addr {
	return c.server
}

type madshieldHandoff struct {
	conn   *quic.Conn
	listen func(ctx context.Context) (net.PacketConn, error)
	once   sync.Once
	err    error
	moved  net.PacketConn
}

func (c *http3ClientImpl) madshieldDial(ctx context.Context, relay string) (*quic.Conn, *madshieldHandoff, error) {
	if !c.server.IsIP() {
		return nil, nil, E.New("handshake from abroad needs the server as an IP address")
	}
	if _, isQUICConfig := c.tlsConfig.(qtls.Config); isQUICConfig {
		return nil, nil, E.New("handshake from abroad needs the standard TLS client")
	}
	tlsConfig, err := c.tlsConfig.STDConfig()
	if err != nil {
		return nil, nil, err
	}
	local, err := net.Dial("udp", relay)
	if err != nil {
		return nil, nil, E.Cause(err, "reach the handshake relay")
	}
	quicConfig := c.quicConfig.Clone()
	quicConfig.InitialPacketSize = madshieldRelayPacketSize
	quicConfig.HandshakeIdleTimeout = madshieldHandshakeWait
	server := c.server.Unwrap().UDPAddr()
	// Not single-use: a single-use transport has no connection ID of its own, and then the server's packets could not
	// be told apart on the new socket.
	transport := &quic.Transport{
		Conn:               quic.WrapConnected(madshieldRelayConn{Conn: local, server: server}),
		ConnectionIDLength: madshieldConnIDLength,
	}
	quicConn, err := transport.DialEarly(ctx, server, tlsConfig, quicConfig)
	if err != nil {
		transport.Close()
		local.Close()
		return nil, nil, qtls.WrapError(err)
	}
	context.AfterFunc(quicConn.Context(), func() {
		transport.Close()
		local.Close()
	})
	dialer, target := c.dialer, c.server
	return quicConn, &madshieldHandoff{
		conn: quicConn,
		listen: func(ctx context.Context) (net.PacketConn, error) {
			return dialer.ListenPacket(ctx, target)
		},
	}, nil
}

// move takes the connection from the relay to a socket of this line, once. The relay's socket stays open but idle
// until the connection ends: closing its transport would close the connection with it.
func (h *madshieldHandoff) move(ctx context.Context) error {
	h.once.Do(func() {
		h.err = h.migrate(ctx)
		if h.err != nil {
			h.err = E.Cause(h.err, "the connection did not move to this line after the handshake")
		} else {
			fmt.Fprintln(os.Stderr, "MadShield: handshake made through the other route; the connection now runs on this line")
		}
	})
	return h.err
}

func (h *madshieldHandoff) migrate(ctx context.Context) error {
	// The socket outlives the request that asked for it.
	socket, err := h.listen(context.WithoutCancel(ctx))
	if err != nil {
		return err
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: madshieldConnIDLength}
	release := func() {
		transport.Close()
		socket.Close()
	}
	path, err := h.conn.AddPath(transport)
	if err != nil {
		release()
		return err
	}
	probeContext, cancel := context.WithTimeout(ctx, madshieldMoveWait)
	defer cancel()
	err = path.Probe(probeContext)
	if err == nil {
		err = path.Switch()
	}
	if err != nil {
		// The transport must not be closed under a live connection that knows it: it goes when the connection does.
		context.AfterFunc(h.conn.Context(), release)
		return err
	}
	h.moved = socket
	context.AfterFunc(h.conn.Context(), release)
	return nil
}

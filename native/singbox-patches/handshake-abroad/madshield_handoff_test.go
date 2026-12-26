//go:build with_quic

package http

// MadShield: the handshake goes through a relay, and the connection then runs without it.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type madshieldTestTLS struct {
	aTLS.Config
	std *tls.Config
}

func (c madshieldTestTLS) STDConfig() (*tls.Config, error) { return c.std, nil }

// A UDP relay: one client on the front, one socket towards the server.
func madshieldTestRelay(t *testing.T, server *net.UDPAddr, forwarded *atomic.Int64) (string, *net.UDPConn, func()) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			client.Store(from)
			forwarded.Add(1)
			back.Write(buffer[:n])
		}
	}()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, err := back.Read(buffer)
			if err != nil {
				return
			}
			if to := client.Load(); to != nil {
				front.WriteToUDP(buffer[:n], to)
			}
		}
	}()
	return front.LocalAddr().String(), back, func() {
		front.Close()
		back.Close()
	}
}

func TestMadShieldHandshakeThroughRelayThenDirect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverSocket.Close()
	serverTransport := &quic.Transport{Conn: serverSocket}
	defer serverTransport.Close()
	listener, err := serverTransport.Listen(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"madshield-test"},
	}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		accepted <- conn
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				io.Copy(stream, stream)
				stream.Close()
			}()
		}
	}()

	var forwarded atomic.Int64
	serverAddress := serverSocket.LocalAddr().(*net.UDPAddr)
	relay, relaySocket, stopRelay := madshieldTestRelay(t, serverAddress, &forwarded)
	defer stopRelay()

	client := &http3ClientImpl{
		dialer:     N.SystemDialer,
		tlsConfig:  madshieldTestTLS{std: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"madshield-test"}}},
		server:     M.SocksaddrFromNet(serverAddress),
		quicConfig: &quic.Config{},
	}
	conn, handoff, err := client.madshieldDial(ctx, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")

	echo := func(message string) {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err = stream.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		stream.Close()
		answer, err := io.ReadAll(stream)
		if err != nil {
			t.Fatal(err)
		}
		if string(answer) != message {
			t.Fatalf("echo: %q", answer)
		}
	}
	echo("through the relay")

	var server *quic.Conn
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("the server accepted nothing")
	}
	relayPort := relaySocket.LocalAddr().(*net.UDPAddr).Port
	if port := server.RemoteAddr().(*net.UDPAddr).Port; port != relayPort {
		t.Fatalf("the handshake did not come from the relay: port %d, relay %d", port, relayPort)
	}

	if err = handoff.move(ctx); err != nil {
		t.Fatal(err)
	}
	movedPort := handoff.moved.LocalAddr().(*net.UDPAddr).Port
	for attempt := 0; server.RemoteAddr().(*net.UDPAddr).Port != movedPort; attempt++ {
		if attempt == 50 {
			t.Fatalf("the server still answers to port %d, not %d", server.RemoteAddr().(*net.UDPAddr).Port, movedPort)
		}
		echo("on this line")
		time.Sleep(20 * time.Millisecond)
	}

	// From here on the relay carries nothing.
	stopRelay()
	before := forwarded.Load()
	echo("without the relay")
	if after := forwarded.Load(); after != before {
		t.Fatalf("the relay still got %d packets", after-before)
	}
}

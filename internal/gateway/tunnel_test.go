package gateway

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestLocalTunnelRelayAndShutdown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveTunnel(ctx, l, func(conn net.Conn) { io.CopyN(conn, conn, 4) }) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("demo")); err != nil {
		t.Fatal(err)
	}
	var response [4]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		t.Fatal(err)
	}
	if string(response[:]) != "demo" {
		t.Fatal("relay changed bytes")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDockerEndpointLocalOnly(t *testing.T) {
	for _, value := range []string{"unix:///var/run/docker.sock", "npipe:////./pipe/dockerDesktopLinuxEngine"} {
		if !localDockerEndpoint(value) {
			t.Fatalf("rejected local endpoint %s", value)
		}
	}
	for _, value := range []string{"tcp://127.0.0.1:2375", "ssh://localhost", "npipe:////remote/pipe/docker", "unix://remote/docker.sock"} {
		if localDockerEndpoint(value) {
			t.Fatalf("accepted nonlocal transport %s", value)
		}
	}
}

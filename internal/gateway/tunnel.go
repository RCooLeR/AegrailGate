package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/RCooLeR/AegrailGate/internal/localdocker"
)

// AdminStream is the fixed in-container half of the operator's Docker exec tunnel.
func AdminStream() error {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:9090", 5*time.Second)
	if err != nil {
		return errors.New("admin connection unavailable")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(35 * time.Second))
	go func() {
		io.Copy(conn, os.Stdin)
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
	}()
	_, err = io.Copy(os.Stdout, conn)
	return err
}

// Tunnel accepts only IPv6 host loopback and verifies the selected Docker context is local.
func Tunnel(ctx context.Context, container string) error {
	return localTunnel(ctx, container, "[::1]:9090", "/usr/local/bin/aegrail-gate")
}

// NativeTunnel opens the standalone native adapter's separate loopback endpoint.
func NativeTunnel(ctx context.Context, container string, port int) error {
	if port < 1 || port > 65535 {
		return errors.New("invalid native admin tunnel port")
	}
	return localTunnel(ctx, container, net.JoinHostPort("::1", strconv.Itoa(port)), "/usr/local/bin/aegrail-nginx")
}

func localTunnel(ctx context.Context, container, listen, executable string) error {
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(container) {
		return errors.New("invalid container name")
	}
	docker, err := localdocker.Current(ctx)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp6", listen)
	if err != nil {
		return err
	}
	defer l.Close()
	return serveTunnel(ctx, l, func(conn net.Conn) {
		request, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		cmd := docker.Command(request, "exec", "-i", container, executable, "admin-stream")
		cmd.WaitDelay = 2 * time.Second
		cmd.Stdin = conn
		cmd.Stdout = conn
		cmd.Stderr = io.Discard
		_ = cmd.Run()
	})
}

func serveTunnel(ctx context.Context, l net.Listener, relay func(net.Conn)) error {
	slots := make(chan struct{}, 8)
	go func() { <-ctx.Done(); l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !trustedPeer(conn.RemoteAddr().String(), []string{"127.0.0.0/8", "::1/128"}) {
			conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(35 * time.Second))
			relay(conn)
		}()
	}
}

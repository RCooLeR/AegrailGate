package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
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
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(container) {
		return errors.New("invalid container name")
	}
	selected, err := exec.CommandContext(ctx, "docker", "context", "show").Output()
	if err != nil {
		return errors.New("cannot read active Docker context")
	}
	endpoint, err := exec.CommandContext(ctx, "docker", "context", "inspect", strings.TrimSpace(string(selected)), "--format", "{{.Endpoints.docker.Host}}").Output()
	address := strings.TrimSpace(string(endpoint))
	if err != nil || !localDockerEndpoint(address) {
		return errors.New("tunnel requires a local Unix socket or Windows named-pipe Docker endpoint")
	}
	l, err := net.Listen("tcp6", "[::1]:9090")
	if err != nil {
		return err
	}
	defer l.Close()
	return serveTunnel(ctx, l, func(conn net.Conn) {
		request, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		cmd := exec.CommandContext(request, "docker", "--host", address, "exec", "-i", container, "/usr/local/bin/aegrail-gate", "admin-stream")
		for _, value := range os.Environ() {
			key, _, _ := strings.Cut(value, "=")
			switch strings.ToUpper(key) {
			case "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH":
			default:
				cmd.Env = append(cmd.Env, value)
			}
		}
		cmd.WaitDelay = 2 * time.Second
		cmd.Stdin = conn
		cmd.Stdout = conn
		cmd.Stderr = io.Discard
		_ = cmd.Run()
	})
}

func localDockerEndpoint(address string) bool {
	if regexp.MustCompile(`^npipe:////\./pipe/[A-Za-z0-9_.-]+$`).MatchString(address) {
		return true
	}
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "unix" && u.Host == "" && strings.HasPrefix(u.Path, "/") && u.Path != "/" && u.RawQuery == "" && u.Fragment == "" && u.User == nil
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

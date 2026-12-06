// Package localdocker pins Docker commands to the active context's local socket or pipe.
package localdocker

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

type Client struct {
	address string
}

func Current(ctx context.Context) (Client, error) {
	selected, err := exec.CommandContext(ctx, "docker", "context", "show").Output()
	if err != nil {
		return Client{}, errors.New("cannot read active Docker context")
	}
	endpoint, err := exec.CommandContext(ctx, "docker", "context", "inspect", strings.TrimSpace(string(selected)), "--format", "{{.Endpoints.docker.Host}}").Output()
	address := strings.TrimSpace(string(endpoint))
	if err != nil || !localEndpoint(address) {
		return Client{}, errors.New("a local Unix socket or Windows named-pipe Docker endpoint is required")
	}
	return Client{address: address}, nil
}

func localEndpoint(address string) bool {
	if regexp.MustCompile(`^npipe:////\./pipe/[A-Za-z0-9_.-]+$`).MatchString(address) {
		return true
	}
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "unix" && u.Host == "" && strings.HasPrefix(u.Path, "/") && u.Path != "/" && u.RawQuery == "" && u.Fragment == "" && u.User == nil
}

func (c Client) Command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", c.address}, args...)...)
	cmd.Env = []string{}
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		switch strings.ToUpper(key) {
		case "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH":
		default:
			cmd.Env = append(cmd.Env, value)
		}
	}
	return cmd
}

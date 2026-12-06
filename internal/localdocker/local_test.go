package localdocker

import "testing"

func TestDockerEndpointLocalOnly(t *testing.T) {
	for _, value := range []string{"unix:///var/run/docker.sock", "npipe:////./pipe/dockerDesktopLinuxEngine"} {
		if !localEndpoint(value) {
			t.Fatalf("rejected local endpoint %s", value)
		}
	}
	for _, value := range []string{"tcp://127.0.0.1:2375", "ssh://localhost", "npipe:////remote/pipe/docker", "unix://remote/docker.sock"} {
		if localEndpoint(value) {
			t.Fatalf("accepted nonlocal transport %s", value)
		}
	}
}

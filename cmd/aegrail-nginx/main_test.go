package main

import (
	"strings"
	"testing"
)

func TestRejectInsecureNativeEndpointsBeforeStartup(t *testing.T) {
	t.Setenv("AEGRAIL_GATE_ADMIN_TOKEN", "")
	t.Setenv("AEGRAIL_GATE_ADMIN_TOKEN_FILE", "")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"serve-npm", "-admin-listen", "0.0.0.0:9090"}, "loopback"},
		{[]string{"serve-npm", "-admin-listen", "192.168.1.2:9090", "-local-admin"}, "loopback"},
		{[]string{"serve-npm", "-admin-origin", "http://admin.example.test"}, "admin_origin"},
		{[]string{"serve", "-admin-origin", "http://admin.example.test"}, "admin_origin"},
		{[]string{"serve", "-ip-feed-url", "http://feed.example.test"}, "HTTPS"},
		{[]string{"serve-npm", "-ip-feed-url", "http://feed.example.test"}, "HTTPS"},
	} {
		if err := run(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want error containing %q", tc.args, err, tc.want)
		}
	}
}

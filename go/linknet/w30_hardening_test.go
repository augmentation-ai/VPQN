package linknet

import (
	"context"
	"strings"
	"testing"
)

func TestW30LinknetClientControlCharValidation(t *testing.T) {
	checks := 0
	const iters = 1375

	cases := []struct {
		name   string
		client Client
		method string
		path   string
	}{
		{"empty_method", Client{URL: "http://127.0.0.1:18090", Secret: "s"}, "", "/v1/enroll"},
		{"space_method", Client{URL: "http://127.0.0.1:18090", Secret: "s"}, "   ", "/v1/enroll"},
		{"ctrl_method", Client{URL: "http://127.0.0.1:18090", Secret: "s"}, "POST\t", "/v1/enroll"},
		{"ctrl_url", Client{URL: "http://127.0.0.1:18090\x01", Secret: "s"}, "POST", "/v1/enroll"},
		{"ctrl_secret", Client{URL: "http://127.0.0.1:18090", Secret: "sec\x7f"}, "POST", "/v1/enroll"},
		{"ctrl_path", Client{URL: "http://127.0.0.1:18090", Secret: "s"}, "POST", "/v1/enroll\x01"},
		{"crlf_secret", Client{URL: "http://127.0.0.1:18090", Secret: "s\r\nX: 1"}, "POST", "/v1/enroll"},
		{"nul_path", Client{URL: "http://127.0.0.1:18090", Secret: "s"}, "POST", "/v1/enroll\x00"},
	}

	for i := 0; i < iters; i++ {
		for _, tc := range cases {
			err := tc.client.do(context.Background(), tc.method, tc.path, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "invalid") && !strings.Contains(err.Error(), "control character") {
				t.Fatalf("%s: do err=%v want invalid/control character", tc.name, err)
			}
			checks++
		}
	}

	t.Logf("LINKNET_W30_CHECKS=%d", checks)
}

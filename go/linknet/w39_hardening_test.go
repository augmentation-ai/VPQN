package linknet

import (
	"context"
	"strings"
	"testing"
)

func TestW39LinknetClientURLAndSecretStrict(t *testing.T) {
	badURLs := []string{
		"ftp://127.0.0.1:18090",
		"https://user:pass@127.0.0.1:18090",
		"https://127.0.0.1:18090?q=1",
		"https://127.0.0.1:18090#frag",
	}
	badSecrets := []string{
		"sec with space",
		"sec\x80nonascii",
		" sec",
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			c := &Client{URL: badURLs[(i/2)%len(badURLs)], Secret: "validsecret"}
			if err := c.do(context.Background(), "POST", "/v1/enroll", nil, nil); err == nil || !strings.Contains(err.Error(), "invalid client URL") {
				t.Fatalf("iter %d c.do bad URL %q err=%v want invalid client URL", i, c.URL, err)
			}
		} else {
			c := &Client{URL: "http://127.0.0.1:18090", Secret: badSecrets[(i/2)%len(badSecrets)]}
			if err := c.do(context.Background(), "POST", "/v1/enroll", nil, nil); err == nil || !strings.Contains(err.Error(), "invalid client secret") {
				t.Fatalf("iter %d c.do bad secret %q err=%v want invalid client secret", i, c.Secret, err)
			}
		}
		checks++
	}
	t.Logf("LINKNET_W39_CHECKS=%d", checks)
}

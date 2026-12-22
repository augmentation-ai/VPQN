package linknet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW41LinknetWhitespaceAndMetadataCaps(t *testing.T) {
	// Client.do must refuse outer whitespace in URL and method.
	badClients := []*Client{
		{URL: " http://127.0.0.1:1", Secret: "secret-123"},
		{URL: "http://127.0.0.1:1 ", Secret: "secret-123"},
	}
	for _, c := range badClients {
		if err := c.do(context.Background(), "POST", "/v1/enroll", nil, nil); err == nil {
			t.Fatalf("expected do refusal for padded URL %q", c.URL)
		}
	}
	c := &Client{URL: "http://127.0.0.1:1", Secret: "secret-123"}
	for _, m := range []string{" POST", "POST "} {
		if err := c.do(context.Background(), m, "/v1/enroll", nil, nil); err == nil {
			t.Fatalf("expected do refusal for padded method %q", m)
		}
	}

	// Handler must refuse outer whitespace in Account and oversized Account/DeviceID/DeviceName.
	badLinked := []Linked{
		{Account: " acct", DeviceID: "dev1", DeviceName: "phone"},
		{Account: "acct ", DeviceID: "dev1", DeviceName: "phone"},
		{Account: strings.Repeat("a", 257), DeviceID: "dev1", DeviceName: "phone"},
		{Account: "acct", DeviceID: strings.Repeat("d", 129), DeviceName: "phone"},
		{Account: "acct", DeviceID: "dev1", DeviceName: strings.Repeat("n", 129)},
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			l := badLinked[i%len(badLinked)]
			h := Handler(func(string) (Linked, bool) { return l, true }, c)
			req := httptest.NewRequest(http.MethodPost, "/net/enroll", nil)
			req.Header.Set("Authorization", "Bearer "+"tok-ok")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != 400 {
				t.Fatalf("iter %d: expected 400 for linked %+v, got %d", i, l, w.Code)
			}
		} else {
			if err := c.do(context.Background(), " POST", "/v1/enroll", nil, nil); err == nil {
				t.Fatalf("iter %d: expected refusal for padded method", i)
			}
		}
		checks++
	}
	t.Logf("LINKNET_W41_CHECKS=%d", checks)
}

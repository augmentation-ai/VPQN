package linknet

import (
	"context"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW6_VPQN_W6_03_StrictUpstreamJSONAndDotDeviceID(t *testing.T) {
	// 1. OnUnlink must reject single-dot "." device ID.
	c := &Client{URL: "http://127.0.0.1:1", Secret: "s"}
	if err := c.OnUnlink(context.Background(), "."); err == nil {
		t.Fatalf("OnUnlink accepted single-dot deviceID '.'")
	}

	// 2. Client.do must reject duplicate JSON keys and trailing garbage from upstream.
	for _, payload := range []string{
		`{"key":"a","key":"b"}`,
		`{"key":"a"} trailing`,
		`null`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(payload))
		}))
		cl := &Client{URL: srv.URL, Secret: "sec"}
		var out map[string]any
		err := cl.do(context.Background(), "POST", "/v1/enroll", map[string]string{}, &out)
		srv.Close()
		if payload == "null" {
			if err != nil {
				continue
			}
			// Handler must not emit HTTP 200 with JSON null body.
			h := Handler(func(tok string) (Linked, bool) { return Linked{Account: "a", DeviceID: "d"}, true }, cl)
			srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`null`))
			}))
			cl.URL = srv2.URL
			req := httptest.NewRequest("POST", "/net/enroll", nil)
			req.Header.Set("Authorization", "Bearer "+"ok")
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			srv2.Close()
			if rr.Code == http.StatusOK {
				t.Fatalf("Handler returned 200 OK for upstream JSON null body")
			}
			continue
		}
		if err == nil {
			t.Fatalf("Client.do accepted malformed upstream JSON %q", payload)
		}
	}
}

func TestW6_FuzzLinknetUnlinkAndJSON(t *testing.T) {
	c := &Client{URL: "http://127.0.0.1:1", Secret: "sec"}
	rng := mrand.New(mrand.NewSource(2026122263))
	badIDs := []string{"", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a..b", "a\x00b", "a\nb", " dev", "dev "}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%2 == 0 {
			id := badIDs[rng.Intn(len(badIDs))]
			if err := c.OnUnlink(context.Background(), id); err == nil {
				t.Fatalf("OnUnlink accepted unsafe deviceID %q", id)
			}
		} else {
			bad := `{"a":"` + strings.Repeat("x", rng.Intn(8)+1) + `","a":"dup"}`
			var out map[string]any
			if err := unmarshalStrictJSON([]byte(bad), &out); err == nil {
				t.Fatalf("unmarshalStrictJSON accepted duplicate key")
			}
		}
		checks++
	}
	t.Logf("LINKNET_W6_CHECKS=%d", checks)
}

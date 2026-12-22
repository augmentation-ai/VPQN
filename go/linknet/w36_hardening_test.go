package linknet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestW36LinknetEmptyMetadataAndBadPath(t *testing.T) {
	c := &Client{URL: "http://127.0.0.1:1", Secret: "s3cr3t"}
	badLinks := []Linked{
		{Account: "", DeviceID: "dev1", DeviceName: "ok"},
		{Account: "   ", DeviceID: "dev1", DeviceName: "ok"},
		{Account: "alice", DeviceID: "", DeviceName: "ok"},
		{Account: "alice", DeviceID: "   ", DeviceName: "ok"},
		{Account: "alice", DeviceID: "../evil", DeviceName: "ok"},
		{Account: "alice", DeviceID: "a/b", DeviceName: "ok"},
	}
	badPaths := []string{"", "   ", "v1/enroll", " /v1/enroll"}
	checks := 0
	for i := 0; i < 18000; i++ {
		if i%2 == 0 {
			lk := badLinks[(i/2)%len(badLinks)]
			h := Handler(func(string) (Linked, bool) { return lk, true }, c)
			req := httptest.NewRequest(http.MethodPost, "/net/enroll", nil)
			req.Header.Set("Authorization", "Bearer "+"tok")
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("iter %d linked=%+v code=%d want 400", i, lk, rr.Code)
			}
		} else {
			p := badPaths[(i/2)%len(badPaths)]
			if err := c.do(context.Background(), http.MethodGet, p, nil, nil); err == nil {
				t.Fatalf("iter %d c.do path=%q succeeded", i, p)
			}
		}
		checks++
	}
	t.Logf("LINKNET_W36_CHECKS=%d", checks)
}

package linknet

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestW34LinknetHandlerRejectsCtrlLinkedFields(t *testing.T) {
	checks := 0
	const iters = 5834

	badCases := []Linked{
		{Account: "acct\x01", DeviceID: "d1", DeviceName: "phone"},
		{Account: "acct", DeviceID: "d1\x7f", DeviceName: "phone"},
		{Account: "acct", DeviceID: "d1", DeviceName: "ph\rone"},
	}

	c := &Client{URL: "http://127.0.0.1:1", Secret: "s"}
	for i := 0; i < iters; i++ {
		for _, bc := range badCases {
			h := Handler(func(string) (Linked, bool) { return bc, true }, c)
			req := httptest.NewRequest(http.MethodPost, "/net/enroll", bytes.NewReader(nil))
			req.Header.Set("Authorization", "Bearer "+"valid-token")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("Handler accepted ctrl Linked field %+v: status=%d want 400", bc, w.Code)
			}
			checks++
		}
	}

	t.Logf("LINKNET_W34_CHECKS=%d", checks)
}

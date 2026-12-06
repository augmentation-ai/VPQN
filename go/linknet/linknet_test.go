package linknet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	var got map[string]string
	var auth string
	up := true
	enroll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			w.WriteHeader(502)
			return
		}
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		io.WriteString(w, `{"control_url":"http://ctl","key":"hskey-auth-x"}`)
	}))
	defer enroll.Close()
	c := &Client{URL: enroll.URL, Secret: "svc-secret"}
	lookup := func(tok string) (Linked, bool) {
		if tok == "good" {
			return Linked{Account: "alice", DeviceID: "ph_1", DeviceName: "Alice PC"}, true
		}
		return Linked{}, false
	}
	h := Handler(lookup, c)
	req := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/net/enroll", strings.NewReader(`{"device_id":"spoofed","account":"mallory"}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := req("bad"); w.Code != 401 {
		t.Fatalf("unlinked token: %d", w.Code)
	}
	w := req("good")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "hskey-auth-x") {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	// Identity comes from the token, never from the body.
	if got["account"] != "alice" || got["device_id"] != "ph_1" || auth != "Bearer svc-secret" {
		t.Fatalf("forwarded %v auth=%q", got, auth)
	}
	up = false
	if w := req("good"); w.Code != 503 || !strings.Contains(w.Body.String(), "stays linked") {
		t.Fatalf("outage: %d %s", w.Code, w.Body)
	}
	if err := c.OnUnlink(context.Background(), "ph_1"); err == nil {
		t.Fatal("unlink during outage must report the error")
	}
}

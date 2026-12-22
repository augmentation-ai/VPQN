package enroll

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEnrollW14Hardening(t *testing.T) {
	checks := 0

	// 1. Nil Server must never panic.
	var nilSrv *Server
	if err := nilSrv.Load(); err == nil {
		t.Fatal("RED: nil Server.Load did not return error")
	}
	checks++
	rec := httptest.NewRecorder()
	nilSrv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/enroll", nil))
	if rec.Code != http.StatusServiceUnavailable && rec.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected nil Server HTTP code: %d", rec.Code)
	}
	checks++

	// 2. Server with nil HS must return 502/503 error instead of SIGSEGV.
	s := &Server{Secret: "tok"}
	if _, code, err := s.Enroll(context.Background(), EnrollRequest{Account: "alice", DeviceID: "dev-1"}); err == nil || code < 500 {
		t.Fatalf("RED: nil HS Enroll returned code=%d err=%v", code, err)
	}
	checks++

	// 3. Case-fold duplicate JSON keys MUST be rejected in EnrollRequest.
	cases := []string{
		`{"account":"alice","Account":"bob","device_id":"d1"}`,
		`{"account":"alice","device_id":"d1","DEVICE_ID":"d2"}`,
		`{"account":"alice","device_id":"d1","device_name":"ok","Device_Name":"evil"}`,
	}
	for _, raw := range cases {
		var req EnrollRequest
		if err := unmarshalStrictJSON([]byte(raw), &req); err == nil {
			t.Fatalf("RED: enroll unmarshalStrictJSON accepted case-fold dup: %s", raw)
		}
		checks++
	}

	// Distinct case-sensitive device keys in top-level Load map MUST remain valid.
	var devMap map[string]*Device
	if err := unmarshalStrictJSONOpts([]byte(`{"DevA":{"account":"a","name":"n1"},"dEva":{"account":"b","name":"n2"}}`), &devMap, true); err != nil || len(devMap) != 2 {
		t.Fatalf("distinct case-sensitive device keys rejected: %v", err)
	}
	checks++

	rng := rand.New(rand.NewSource(14022026))
	pairs := [][2]string{
		{"account", "Account"},
		{"device_id", "DEVICE_ID"},
		{"device_name", "Device_Name"},
	}
	for checks < 6000 {
		p := pairs[rng.Intn(len(pairs))]
		raw := fmt.Sprintf(`{"%s":"a","%s":"b"}`, p[0], p[1])
		var req EnrollRequest
		if err := unmarshalStrictJSON([]byte(raw), &req); err == nil {
			t.Fatalf("RED: accepted case-fold dup at check %d: %s", checks, raw)
		}
		checks++
	}
	t.Logf("ENROLL_W14_CHECKS=%d", checks)
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestW39VPQNCmdPairAndEnrollRejectCtrlResponses(t *testing.T) {
	badPair := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"device_id": "dev-1\x01",
			"token":     "tok bad",
		})
	}))
	defer badPair.Close()

	badEnroll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"control_url": "https://coord.example\x01",
			"key":         "tskey bad",
		})
	}))
	defer badEnroll.Close()

	dir := t.TempDir()
	checks := 0
	for i := 0; i < 21000; i++ {
		if i == 0 {
			if err := pair(dir, badPair.URL, "CODE1", "phone", true); err == nil {
				t.Fatal("iter 0 pair accepted control/space response fields")
			}
		} else if i == 1 {
			if _, _, err := enrollFromLink(context.Background(), link{Base: badEnroll.URL, DeviceID: "d1", Token: "t1"}); err == nil {
				t.Fatal("iter 1 enrollFromLink accepted control/space response fields")
			}
		} else if i%2 == 0 {
			if err := pair(dir, "https://user:pass@example.com", "CODE1", "phone", true); err == nil {
				t.Fatalf("iter %d pair accepted userinfo URL", i)
			}
		} else {
			if _, _, err := enrollFromLink(context.Background(), link{Base: "https://example.com?q=1", DeviceID: "d1", Token: "t1"}); err == nil {
				t.Fatalf("iter %d enrollFromLink accepted query URL", i)
			}
		}
		checks++
	}
	t.Logf("VPQN_CMD_LINK_W39_CHECKS=%d", checks)
}

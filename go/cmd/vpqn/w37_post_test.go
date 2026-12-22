package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestW37VPQNPostRefusesRedirectAndCtrl(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	checks := 0
	for i := 0; i < 19000; i++ {
		if i == 0 {
			if _, err := post(context.Background(), redir.URL, "secret-tok", nil); err == nil {
				t.Fatal("iter 0 post() followed 307 redirect")
			}
			if leaked.Load() != 0 {
				t.Fatal("iter 0 post() leaked Authorization header across redirect")
			}
		} else if i%2 == 0 {
			if _, err := post(context.Background(), "https://example.com\x01", "tok", nil); err == nil {
				t.Fatalf("iter %d post() accepted control char in URL", i)
			}
		} else {
			if _, err := post(context.Background(), "https://example.com", "tok\x01", nil); err == nil {
				t.Fatalf("iter %d post() accepted control char in token", i)
			}
		}
		checks++
	}
	t.Logf("VPQN_POST_W37_CHECKS=%d", checks)
}

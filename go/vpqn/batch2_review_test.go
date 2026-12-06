package vpqn

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestSavedIdentityCannotRebindWithoutCoordinator verifies Finding 2:
// an existing saved node with an empty or absent control.url must never contact
// a different supplied coordinator or overwrite control.url; it must either
// recover its original coordinator from verified state or fail closed first.
func TestSavedIdentityCannotRebindWithoutCoordinator(t *testing.T) {
	c := testControl(t, false)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.HTTPTestServer.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()

	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		http.Error(w, "wrong coordinator", http.StatusTeapot)
	}))
	t.Cleanup(other.Close)

	for _, mode := range []string{"empty", "missing"} {
		t.Run("registered_"+mode+"_control_url", func(t *testing.T) {
			otherHits.Store(0)
			ctlPath := filepath.Join(dir, "control.url")
			if mode == "empty" {
				if err := os.WriteFile(ctlPath, []byte("\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				_ = os.Remove(ctlPath)
			}
			_, err := startFor(t, dir, other.URL, 5*time.Second)
			if !errors.Is(err, ErrControlMismatch) {
				t.Fatalf("want ErrControlMismatch, got %v (requests=%d)", err, otherHits.Load())
			}
			if got := otherHits.Load(); got != 0 {
				t.Fatalf("contacted wrong coordinator %d times before refusing", got)
			}
			if saved := loadControl(dir); saved == other.URL {
				t.Fatalf("overwrote control.url with untrusted coordinator")
			}
			// Recovering original coordinator when starting keyless (ControlURL == "") works.
			n2, err := startFor(t, dir, "", 20*time.Second)
			if err != nil {
				t.Fatalf("keyless restart should recover original coordinator from state: %v", err)
			}
			n2.Close()
			if !sameControl(loadControl(dir), c.HTTPTestServer.URL) {
				t.Fatalf("control.url not restored to original coordinator: got %q", loadControl(dir))
			}
		})
	}

	t.Run("unverified_state_without_control_url_fails_closed", func(t *testing.T) {
		otherHits.Store(0)
		d2 := t.TempDir()
		if err := os.MkdirAll(filepath.Join(d2, "tsnet"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d2, "tsnet", "tailscaled.state"), []byte(`{"_machinekey":"eA==","profile-1":"e30="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d2, "control.url"), []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := startFor(t, d2, other.URL, 5*time.Second)
		if !errors.Is(err, ErrControlMismatch) {
			t.Fatalf("want ErrControlMismatch, got %v (requests=%d)", err, otherHits.Load())
		}
		if got := otherHits.Load(); got != 0 {
			t.Fatalf("contacted unverified coordinator %d times", got)
		}
		if saved := loadControl(d2); saved != "" {
			t.Fatalf("wrote control.url for unverified identity: %q", saved)
		}
	})
}

// TestReviewForgetStateRejectsRelativeDirectory verifies Finding 10a:
// core ForgetState refuses arbitrary relative directories, matching mobile.Forget.
func TestReviewForgetStateRejectsRelativeDirectory(t *testing.T) {
	base := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	for _, rel := range []string{"rel", "./rel", "sub/rel", "../rel"} {
		target := filepath.Join(base, "rel", "tsnet")
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(target, "tailscaled.state")
		if err := os.WriteFile(marker, []byte(`{"_machinekey":"eA=="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ForgetState(rel); err == nil {
			t.Fatalf("ForgetState(%q) accepted a relative directory", rel)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("ForgetState(%q) deleted state despite refusing: %v", rel, err)
		}
	}
}

// TestLeaveCompletesHTTPBodyBeforeLeft verifies Finding 10c:
// POST /v1/leave sends a complete Content-Length-framed JSON body before Left closes,
// even when the embedder closes the node immediately upon <-n.Left.
func TestLeaveCompletesHTTPBodyBeforeLeft(t *testing.T) {
	c := testControl(t, false)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.HTTPTestServer.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		<-n.Left
		n.Close()
	}()

	req, err := http.NewRequest("POST", "http://"+n.APIAddr()+"/v1/leave", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /v1/leave: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /v1/leave body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(body))
	}
	if cl := resp.Header.Get("Content-Length"); cl != strconv.Itoa(len(body)) {
		t.Fatalf("want exact Content-Length=%d, got %q", len(body), cl)
	}
	var out struct {
		Left bool `json:"left"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.Left {
		t.Fatalf("bad leave body: %q err=%v", string(body), err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Left did not close after /v1/leave")
	}
}

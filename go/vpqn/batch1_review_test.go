package vpqn

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewStartDoesNotEnrollWhenStateCannotBeInspected(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "tsnet")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const stateFile = "tailscaled.state"
	if err := os.Symlink(stateFile, filepath.Join(stateDir, stateFile)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	called := false
	_, err := Start(ctx, Config{
		Dir: dir, Hostname: "review", Enroll: func(context.Context) (string, string, error) {
			called = true
			cancel()
			return "", "", context.Canceled
		},
	})
	if called {
		t.Fatal("an unreadable state path was treated as permission to enrol")
	}
	if err == nil {
		t.Fatal("want an error for an unreadable state path")
	}
}

func TestReviewNeverJoinedRejectsInvalidEvidence(t *testing.T) {
	for name, fixture := range map[string]string{
		"null machine key":      `{"_machinekey":null}`,
		"null profile table":    `{"_machinekey":"eA==","_profiles":"bnVsbA=="}`,
		"unknown saved profile": `{"_machinekey":"eA==","profile-1234":"eA=="}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "tsnet")
			if err := os.Mkdir(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stateDir, "tailscaled.state"), []byte(fixture), 0o600); err != nil {
				t.Fatal(err)
			}
			if neverJoined(dir) {
				t.Fatal("ambiguous state was accepted as proof that the device never joined")
			}
		})
	}
}

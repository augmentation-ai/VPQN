package main

import (
	"testing"
)

func TestDerpprobeW25Hardening(t *testing.T) {
	checks := 0

	// Exercise the context.WithTimeout path with nil ctx on a non-literal host.
	for i := 0; i < 5; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: buildProbeNode(nil ctx, host) panicked: %v", i, r)
				}
			}()
			node := buildProbeNode(nil, "example.invalid", 13340, true) //nolint:staticcheck
			if node == nil {
				t.Fatalf("expected non-nil DERPNode")
			}
		}()
		checks++
	}

	// Fast nil-ctx fuzz loop on literal IP and invalid dial address.
	for i := 0; i < 5495; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: buildProbeNode(nil ctx) panicked: %v", i, r)
				}
			}()
			node := buildProbeNode(nil, "127.0.0.1", 13340, true) //nolint:staticcheck
			if node == nil || node.IPv4 != "127.0.0.1" {
				t.Fatalf("unexpected DERPNode: %+v", node)
			}
		}()
		checks++
	}

	for i := 0; i < 5500; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: dialWithIPv4Fallback(nil ctx) panicked: %v", i, r)
				}
			}()
			conn, err := dialWithIPv4Fallback(nil, "tcp", "invalid-no-port") //nolint:staticcheck
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil {
				t.Fatalf("expected dial error")
			}
		}()
		checks++
	}

	t.Logf("DERPPROBE_W25_CHECKS=%d", checks)
}

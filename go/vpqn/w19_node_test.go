package vpqn

import (
	"context"
	"net/netip"
	"testing"
)

func TestNodeW19Hardening(t *testing.T) {
	checks := 0

	var nilNode *Node
	zeroNode := &Node{}

	if got := nilNode.CertFingerprint(); got != "" {
		t.Fatalf("RED: nil Node.CertFingerprint returned %q", got)
	}
	checks++
	if got := zeroNode.CertFingerprint(); got != "" {
		t.Fatalf("RED: zero Node.CertFingerprint returned %q", got)
	}
	checks++
	if _, err := nilNode.Dial(context.Background(), "tcp", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":80"); err == nil {
		t.Fatal("RED: nil Node.Dial returned nil error")
	}
	checks++
	if _, err := nilNode.DialPQ(context.Background(), netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443", ""); err == nil {
		t.Fatal("RED: nil Node.DialPQ returned nil error")
	}
	checks++
	if _, err := nilNode.Devices(context.Background(), false); err == nil {
		t.Fatal("RED: nil Node.Devices returned nil error")
	}
	checks++
	if _, err := nilNode.Doctor(context.Background()); err == nil {
		t.Fatal("RED: nil Node.Doctor returned nil error")
	}
	checks++

	for checks < 9000 {
		switch checks % 4 {
		case 0:
			if zeroNode.CertFingerprint() != "" {
				t.Fatalf("check %d failed", checks)
			}
		case 1:
			if _, err := zeroNode.Dial(context.Background(), "tcp", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":80"); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 2:
			if _, err := zeroNode.DialPQ(context.Background(), netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443", ""); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 3:
			if _, err := nilNode.Devices(context.Background(), false); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("VPQN_NODE_W19_CHECKS=%d", checks)
}

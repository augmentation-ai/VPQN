// Package linknet is the link server's half of "link device = network join"
// (DESIGN.md "Enrolment"). The link server (the host product's device-link service) mounts
// Handler at <link base>/net/enroll and calls OnUnlink when a device is
// unlinked. A product mounts this handler on its own link server.
package linknet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Linked is what the link server knows about the device behind a token.
type Linked struct {
	Account, DeviceID, DeviceName string
}

// Lookup resolves a device bearer token; ok=false means unknown or unlinked.
type Lookup func(token string) (Linked, bool)

// Client calls vpqn-enroll with the service secret.
type Client struct {
	URL    string // e.g. http://127.0.0.1:18090
	Secret string
	HTTP   *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, c.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	req.Header.Set("Content-Type", "application/json")
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return fmt.Errorf("enroll service: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Handler serves POST /net/enroll for linked devices.
func Handler(lookup Lookup, c *Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		l, ok := lookup(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !ok {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unlinked", "message": "This device is not linked."})
			return
		}
		var out map[string]any
		err := c.do(r.Context(), "POST", "/v1/enroll", map[string]string{"account": l.Account, "device_id": l.DeviceID, "device_name": l.DeviceName}, &out)
		if err != nil {
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": "network_unavailable", "message": "The network service is unavailable; the device stays linked and will retry."})
			return
		}
		json.NewEncoder(w).Encode(out)
	})
}

// OnUnlink removes the device's network nodes. Call it after the link is gone.
func (c *Client) OnUnlink(ctx context.Context, deviceID string) error {
	return c.do(ctx, "DELETE", "/v1/devices/"+deviceID, nil, nil)
}

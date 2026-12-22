// Package linknet is the link server's half of "link device = network join"
// (DESIGN.md "Enrolment"). The link server (the host product's device-link service) mounts
// Handler at <link base>/net/enroll and calls OnUnlink when a device is
// unlinked. A product mounts this handler on its own link server.
package linknet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

func unmarshalStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanNoDupKeysDepth(dec, tok, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return json.Unmarshal(raw, dst)
}

const maxJSONDepth = 64

func scanNoDupKeys(dec *json.Decoder, tok json.Token) error {
	return scanNoDupKeysDepth(dec, tok, 0)
}

func scanNoDupKeysDepth(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate JSON key %q", k)
			}
			lk := strings.ToLower(k)
			if _, dup := seenFold[lk]; dup {
				return fmt.Errorf("duplicate JSON key (case-folded) %q", k)
			}
			seen[k] = struct{}{}
			seenFold[lk] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanNoDupKeysDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanNoDupKeysDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	if c == nil || strings.TrimSpace(c.URL) == "" || strings.TrimSpace(c.URL) != c.URL || strings.TrimSpace(c.Secret) == "" {
		return errors.New("enroll service: client URL and secret required")
	}
	if method == "" || strings.TrimSpace(method) != method {
		return errors.New("enroll service: invalid HTTP method")
	}
	if path == "" || strings.TrimSpace(path) != path || !strings.HasPrefix(path, "/") {
		return errors.New("enroll service: invalid request path")
	}
	for _, s := range []string{c.URL, c.Secret, method, path} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return errors.New("enroll service: control character in request parameter")
			}
		}
	}
	for i := 0; i < len(c.Secret); i++ {
		if c.Secret[i] <= 0x20 || c.Secret[i] >= 0x7f {
			return errors.New("enroll service: invalid client secret")
		}
	}
	parsedURL, perr := url.Parse(c.URL)
	if perr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" ||
		parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return errors.New("enroll service: invalid client URL")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	req.Header.Set("Content-Type", "application/json")
	h := c.HTTP
	if h == nil {
		h = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := h.Do(req)
	if err != nil {
		return err
	}
	if resp == nil || resp.Body == nil {
		return errors.New("enroll service: empty response")
	}
	defer resp.Body.Close()
	const maxRespBytes = 64 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return fmt.Errorf("enroll service: read response: %w", err)
	}
	if len(b) > maxRespBytes {
		return errors.New("enroll service: response exceeds 64 KiB limit")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("enroll service: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return unmarshalStrictJSON(b, out)
	}
	return nil
}

// Handler serves POST /net/enroll for linked devices.
func Handler(lookup Lookup, c *Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w == nil {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r == nil || r.URL == nil {
			w.WriteHeader(400)
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		tok, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		tokBad := !hasBearer || tok == "" || strings.TrimSpace(tok) != tok
		for i := 0; !tokBad && i < len(tok); i++ {
			if tok[i] < 0x20 || tok[i] == 0x7f {
				tokBad = true
			}
		}
		if tokBad || lookup == nil {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unlinked", "message": "This device is not linked."})
			return
		}
		l, ok := lookup(tok)
		if !ok {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unlinked", "message": "This device is not linked."})
			return
		}
		for _, field := range []string{l.Account, l.DeviceID, l.DeviceName} {
			for i := 0; i < len(field); i++ {
				if field[i] < 0x20 || field[i] == 0x7f {
					w.WriteHeader(400)
					json.NewEncoder(w).Encode(map[string]string{"error": "invalid_linked_device", "message": "Linked device metadata contains control characters."})
					return
				}
			}
		}
		if strings.TrimSpace(l.Account) == "" || strings.TrimSpace(l.Account) != l.Account || len(l.Account) > 256 ||
			strings.TrimSpace(l.DeviceID) == "" || len(l.DeviceID) > 128 || len(l.DeviceName) > 128 ||
			l.DeviceID == "." || strings.ContainsAny(l.DeviceID, "/\\?#") || strings.Contains(l.DeviceID, "..") || strings.TrimSpace(l.DeviceID) != l.DeviceID {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_linked_device", "message": "Linked device account and device_id are required and must be safe."})
			return
		}
		if c == nil {
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": "network_unavailable", "message": "The network service is unavailable; the device stays linked and will retry."})
			return
		}
		var out map[string]any
		err := c.do(r.Context(), "POST", "/v1/enroll", map[string]string{"account": l.Account, "device_id": l.DeviceID, "device_name": l.DeviceName}, &out)
		if err != nil || out == nil {
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": "network_unavailable", "message": "The network service is unavailable; the device stays linked and will retry."})
			return
		}
		json.NewEncoder(w).Encode(out)
	})
}

// OnUnlink removes the device's network nodes. Call it after the link is gone.
func (c *Client) OnUnlink(ctx context.Context, deviceID string) error {
	if deviceID == "" || deviceID == "." || strings.ContainsAny(deviceID, "/\\?#") || strings.Contains(deviceID, "..") || strings.TrimSpace(deviceID) != deviceID {
		return fmt.Errorf("linknet: invalid device_id")
	}
	for i := 0; i < len(deviceID); i++ {
		if deviceID[i] < 0x20 || deviceID[i] == 0x7f {
			return fmt.Errorf("linknet: control character in device_id")
		}
	}
	return c.do(ctx, "DELETE", "/v1/devices/"+url.PathEscape(deviceID), nil, nil)
}

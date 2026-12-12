// Package clients calls Cloud, NetGuard and the identity provider as
// pf-labd's service account (OAuth 2.0 client credentials). The account
// holds only the lab-service role: it can provision lab networks and lab
// VMs, read NetGuard, and triage alerts the isolation probe raises.
package clients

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
	"sync"
	"time"
)

// ErrNotFound is a 404 from the called service.
var ErrNotFound = errors.New("not found")

// HTTPError is any other unexpected answer.
type HTTPError struct {
	Status int
	Title  string
	Detail string
	Fields []string
}

func (e *HTTPError) Error() string {
	msg := fmt.Sprintf("%d %s", e.Status, e.Title)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if len(e.Fields) > 0 {
		msg += " (" + strings.Join(e.Fields, "; ") + ")"
	}
	return msg
}

// Tokens obtains and caches access tokens with the client-credentials grant.
type Tokens struct {
	URL, ClientID, Secret string
	HTTP                  *http.Client
	mu                    sync.Mutex
	token                 string
	expires               time.Time
}

// Token returns a valid access token.
func (t *Tokens) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && time.Until(t.expires) > 30*time.Second {
		return t.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {t.ClientID}, "client_secret": {t.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("token request answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", errors.New("token response without an access token")
	}
	t.token, t.expires = out.AccessToken, time.Now().Add(time.Duration(out.ExpiresIn)*time.Second)
	return t.token, nil
}

// Client calls one service.
type Client struct {
	Base   string
	Tokens *Tokens
	HTTP   *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	token, err := c.Tokens.Token(ctx)
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	case resp.StatusCode >= 300:
		var p struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
			Errors []struct {
				Field   string `json:"field"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(raw, &p)
		e := &HTTPError{Status: resp.StatusCode, Title: p.Title, Detail: p.Detail}
		for _, f := range p.Errors {
			e.Fields = append(e.Fields, f.Field+": "+f.Message)
		}
		return e
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// --- Cloud -----------------------------------------------------------------------

// Network is the part of a Cloud network pf-labd uses.
type Network struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	CIDR       string `json:"cidr"`
	BridgeName string `json:"bridge_name"`
}

// Workload is the part of a Cloud workload pf-labd uses.
type Workload struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	IP            string `json:"ip"`
	State         string `json:"state"`
	StatusMessage string `json:"status_message"`
	NetworkID     string `json:"network_id"`
}

// Cloud calls pf-cloudd.
type Cloud struct{ *Client }

// CreateLabNetwork creates a lab network.
func (c Cloud) CreateLabNetwork(ctx context.Context, projectID, name, cidr string) (Network, error) {
	var n Network
	err := c.do(ctx, http.MethodPost, "/api/v1/cloud/networks", map[string]string{
		"project_id": projectID, "name": name, "kind": "lab", "cidr": cidr}, &n)
	return n, err
}

// DeleteNetwork deletes a network (it must have no workloads).
func (c Cloud) DeleteNetwork(ctx context.Context, id, name string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/cloud/networks/"+id+"?confirm="+url.QueryEscape(name), nil, nil)
}

// CreateVM creates a VM on a network.
func (c Cloud) CreateVM(ctx context.Context, projectID, name, template, networkID, bootScript string, lifetime int) (Workload, error) {
	var w Workload
	err := c.do(ctx, http.MethodPost, "/api/v1/cloud/workloads", map[string]any{
		"project_id": projectID, "name": name, "template": template, "network_id": networkID,
		"boot_script": bootScript, "lifetime_seconds": lifetime}, &w)
	return w, err
}

// Workload reads a workload.
func (c Cloud) Workload(ctx context.Context, id string) (Workload, error) {
	var w Workload
	err := c.do(ctx, http.MethodGet, "/api/v1/cloud/workloads/"+id, nil, &w)
	return w, err
}

// DeleteWorkload deletes a workload.
func (c Cloud) DeleteWorkload(ctx context.Context, id, name string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/cloud/workloads/"+id+"?confirm="+url.QueryEscape(name), nil, nil)
}

// Networks lists a project's networks.
func (c Cloud) Networks(ctx context.Context, projectID string) ([]Network, error) {
	var out struct {
		Items []Network `json:"items"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/cloud/networks?project_id="+url.QueryEscape(projectID), nil, &out)
	return out.Items, err
}

// --- NetGuard -----------------------------------------------------------------------

// Sensor is the part of a NetGuard sensor pf-labd checks.
type Sensor struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Interfaces  []string `json:"interfaces"`
	EngineError string   `json:"engine_error"`
}

// Event is the part of a NetGuard event the isolation verdict uses.
type Event struct {
	ID      int64             `json:"id"`
	Kind    string            `json:"kind"`
	SrcIP   string            `json:"src_ip"`
	DstIP   string            `json:"dst_ip"`
	DstPort int               `json:"dst_port"`
	Proto   string            `json:"proto"`
	Details map[string]string `json:"details"`
}

// Alert is the part of a NetGuard alert pf-labd triages.
type Alert struct {
	ID       string `json:"id"`
	Detector string `json:"detector"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

// NetGuard calls pf-netguardd.
type NetGuard struct{ *Client }

// Sensors lists the sensors.
func (n NetGuard) Sensors(ctx context.Context) ([]Sensor, error) {
	var out struct {
		Items []Sensor `json:"items"`
	}
	err := n.do(ctx, http.MethodGet, "/api/v1/network/sensors", nil, &out)
	return out.Items, err
}

// Healthy reports whether a sensor reports without engine errors.
func Healthy(sensors []Sensor) (Sensor, bool) {
	for _, s := range sensors {
		if s.Status == "reporting" && s.EngineError == "" {
			return s, true
		}
	}
	return Sensor{}, false
}

// Events returns every event involving ip since a time (up to 2000).
func (n NetGuard) Events(ctx context.Context, ip string, since time.Time) ([]Event, error) {
	var all []Event
	before := int64(0)
	for range 4 {
		q := url.Values{"ip": {ip}, "since": {since.UTC().Format(time.RFC3339)}, "limit": {"500"}}
		if before > 0 {
			q.Set("before", fmt.Sprint(before))
		}
		var page struct {
			Items      []Event `json:"items"`
			NextBefore int64   `json:"next_before"`
		}
		if err := n.do(ctx, http.MethodGet, "/api/v1/network/events?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextBefore == 0 {
			break
		}
		before = page.NextBefore
	}
	return all, nil
}

// OpenAlerts lists open alerts involving ip from one detector.
func (n NetGuard) OpenAlerts(ctx context.Context, ip, detector string) ([]Alert, error) {
	var out struct {
		Items []Alert `json:"items"`
	}
	q := url.Values{"ip": {ip}, "detector": {detector}, "status": {"open"}}
	err := n.do(ctx, http.MethodGet, "/api/v1/network/alerts?"+q.Encode(), nil, &out)
	return out.Items, err
}

// CloseAlert closes an alert with a reason.
func (n NetGuard) CloseAlert(ctx context.Context, id, reason string) error {
	return n.do(ctx, http.MethodPost, "/api/v1/network/alerts/"+id+"/status", map[string]string{"status": "closed", "reason": reason}, nil)
}

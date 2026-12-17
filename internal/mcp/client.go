package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxAnswer is the largest API answer read.
const maxAnswer = 64 << 20

// Client reads the DeaconGuard server's API with an API token.
type Client struct {
	base  *url.URL
	token string
	http  *http.Client
	agent string
}

// NewClient checks the server's address and token. caPEM, when given, is
// the only certificate authority trusted for the server, such as its own
// self-signed certificate; otherwise the system's are.
func NewClient(address, token string, caPEM []byte, version string) (*Client, error) {
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(address), "/"))
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, fmt.Errorf("the server's address must be like https://deaconguard.example.com:8443, not %q", address)
	}
	if base.Scheme == "http" && !loopback(base.Hostname()) {
		return nil, errors.New("use https: the API token would cross the network unencrypted")
	}
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, "dgt_") {
		return nil, errors.New("an API token starts with dgt_: create one under My account, API tokens, with the Viewer role")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the CA file has no PEM certificate")
		}
		config.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &Client{base: base, token: token, agent: "deaconguard-mcp/" + version,
		http: &http.Client{Transport: transport, Timeout: 2 * time.Minute,
			// A redirect would send the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func ipTexts(addresses []net.IP) []string {
	var texts []string
	for _, address := range addresses {
		texts = append(texts, address.String())
	}
	return texts
}

func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Get reads path, decoding the JSON answer into value.
func (c *Client) Get(ctx context.Context, path string, query url.Values, value any) error {
	return c.do(ctx, http.MethodGet, path, query, nil, value)
}

// Post sends body as JSON.
func (c *Client) Post(ctx context.Context, path string, body, value any) error {
	return c.do(ctx, http.MethodPost, path, nil, body, value)
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, value any) error {
	target := *c.base
	target.Path = strings.TrimRight(c.base.Path, "/") + path
	target.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", c.agent)
	request.Header.Set("X-Requested-With", "deaconguard")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	answer, err := c.http.Do(request)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return errors.New("the server's certificate isn't trusted: give its certificate with --ca-file (or DEACONGUARD_CA_FILE)")
		}
		var name x509.HostnameError
		if errors.As(err, &name) {
			return fmt.Errorf("the server's certificate isn't for %s: use an address it names (%s)", c.base.Hostname(), strings.Join(append(name.Certificate.DNSNames, ipTexts(name.Certificate.IPAddresses)...), ", "))
		}
		return fmt.Errorf("reach the DeaconGuard server: %w", err)
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswer))
	if err != nil {
		return fmt.Errorf("read the DeaconGuard server's answer: %w", err)
	}
	if answer.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &failure)
		switch answer.StatusCode {
		case http.StatusUnauthorized:
			return errors.New("the DeaconGuard server refused the API token: it may have expired or been revoked")
		case http.StatusForbidden:
			return fmt.Errorf("the API token's role doesn't allow this: %s", failure.Error)
		case http.StatusNotFound:
			return errors.New("not found on the DeaconGuard server")
		}
		if failure.Error != "" {
			return fmt.Errorf("the DeaconGuard server said: %s", failure.Error)
		}
		return fmt.Errorf("the DeaconGuard server answered %s", answer.Status)
	}
	if value == nil {
		return nil
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("the DeaconGuard server's answer isn't JSON; is %s a DeaconGuard server?", c.base.Host)
	}
	return nil
}

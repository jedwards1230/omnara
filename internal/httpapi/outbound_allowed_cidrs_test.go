package httpapi

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/omnara-ai/omnara/internal/agentconfig"
	"github.com/omnara-ai/omnara/internal/ssrf"
)

// cmd/api passes OMNARA_OUTBOUND_ALLOWED_CIDRS to httpapi as HTTPS-only
// prefixes on the endpoint allowlist (config.ModelAndMCPAllowlist).
func outboundOnlyAllowlist(cidr string) *ssrf.Allowlist {
	return (*ssrf.Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix(cidr)})
}

func TestValidateModelProviderBaseURLNetworkPolicyHonorsOutboundAllowlist(t *testing.T) {
	allowed := outboundOnlyAllowlist("10.0.0.5/32")
	for _, tc := range []struct {
		name    string
		baseURL string
		allowed *ssrf.Allowlist
		wantErr bool
	}{
		{name: "listed private ip", baseURL: "https://10.0.0.5/v1", allowed: allowed},
		{name: "listed private ip any port", baseURL: "https://10.0.0.5:8443/v1", allowed: allowed},
		{name: "private ip without allowlist", baseURL: "https://10.0.0.5/v1", wantErr: true},
		{name: "unlisted private ip", baseURL: "https://10.0.0.6/v1", allowed: allowed, wantErr: true},
		{name: "metadata", baseURL: "http://169.254.169.254/v1", allowed: allowed, wantErr: true},
		{name: "hostname checked at dial time", baseURL: "https://models.example.com/v1", allowed: allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateModelProviderBaseURLNetworkPolicy(tc.baseURL, false, tc.allowed)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validate %s error = %v, wantErr %v", tc.baseURL, err, tc.wantErr)
			}
		})
	}
}

func TestNewWiresOutboundAllowlistIntoMCPOverHTTPSOnly(t *testing.T) {
	tlsDestination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsDestination.Close()
	plainDestination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plainDestination.Close()
	// ParseAllowedPrefixes rejects loopback; build the prefix directly.
	allowed := outboundOnlyAllowlist("127.0.0.1/32")

	// The allowlist must survive a later WithAgentConfigOptions, which cmd/api
	// only passes in insecure dev mode.
	server := mustNewUnitServer(t,
		WithEndpointAllowlist(allowed),
		WithAgentConfigOptions(agentconfig.CompileOptions{}),
	)
	if server.agentConfigOptions.EndpointAllowlist != allowed {
		t.Fatalf("agent config allowlist = %+v, want %+v", server.agentConfigOptions.EndpointAllowlist, allowed)
	}
	get := func(client *http.Client, target string) error {
		response, err := client.Get(target)
		if err == nil {
			_ = response.Body.Close()
		}
		return err
	}
	// The test server's certificate is untrusted, so a verification error
	// proves the guard let the connection through.
	var certErr *tls.CertificateVerificationError
	for name, client := range map[string]*http.Client{
		"MCP OAuth":    server.mcpAuth.HTTPClient,
		"MCP endpoint": server.mcpAuth.EndpointHTTPClient,
	} {
		if err := get(client, tlsDestination.URL); !errors.As(err, &certErr) {
			t.Fatalf("%s client over HTTPS error = %v, want a certificate error after connecting", name, err)
		}
		if err := get(client, plainDestination.URL); !errors.Is(err, ssrf.ErrBlockedAddress) {
			t.Fatalf("%s client over plain HTTP error = %v, want ErrBlockedAddress", name, err)
		}
	}
	unlisted := mustNewUnitServer(t)
	if err := get(unlisted.mcpAuth.EndpointHTTPClient, tlsDestination.URL); !errors.Is(err, ssrf.ErrBlockedAddress) {
		t.Fatalf("MCP endpoint client without allowlist error = %v, want ErrBlockedAddress", err)
	}
}

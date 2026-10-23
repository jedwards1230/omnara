package ssrf

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseAllowedPrefixes(t *testing.T) {
	tests := []struct {
		name    string
		cidrs   []string
		want    []string
		wantErr string
	}{
		{name: "empty", cidrs: nil},
		{name: "blank entries", cidrs: []string{"", "  "}},
		{name: "single ipv4", cidrs: []string{"10.0.0.5/32"}, want: []string{"10.0.0.5/32"}},
		{
			name:  "multiple with whitespace",
			cidrs: []string{" 10.0.0.0/24 ", "\t192.0.2.10/32", "172.16.0.0/12"},
			want:  []string{"10.0.0.0/24", "192.0.2.10/32", "172.16.0.0/12"},
		},
		{name: "host bits masked", cidrs: []string{"10.0.0.5/24"}, want: []string{"10.0.0.0/24"}},
		{name: "ipv6 ula", cidrs: []string{"fd00:1234::/48"}, want: []string{"fd00:1234::/48"}},
		{name: "not a cidr", cidrs: []string{"not-a-cidr"}, wantErr: "invalid CIDR"},
		{name: "bare ip", cidrs: []string{"10.0.0.5"}, wantErr: "invalid CIDR"},
		{name: "ip and port", cidrs: []string{"10.0.0.5:443"}, wantErr: "invalid CIDR"},
		{name: "bad length", cidrs: []string{"10.0.0.0/33"}, wantErr: "invalid CIDR"},
		{name: "ipv6 zone", cidrs: []string{"fe80::1%eth0/128"}, wantErr: "invalid CIDR"},
		{name: "one bad entry fails all", cidrs: []string{"10.0.0.5/32", "nope"}, wantErr: "invalid CIDR"},
		{name: "ipv4 any", cidrs: []string{"0.0.0.0/0"}, wantErr: "allows every address"},
		{name: "ipv6 any", cidrs: []string{"::/0"}, wantErr: "allows every address"},
		{name: "metadata", cidrs: []string{"169.254.169.254/32"}, wantErr: "169.254.0.0/16"},
		{name: "covers link-local", cidrs: []string{"128.0.0.0/1"}, wantErr: "169.254.0.0/16"},
		{name: "ipv6 link-local", cidrs: []string{"fe80::/64"}, wantErr: "fe80::/10"},
		{name: "ipv4 multicast", cidrs: []string{"239.1.2.3/32"}, wantErr: "224.0.0.0/4"},
		{name: "ipv6 multicast", cidrs: []string{"ff02::1/128"}, wantErr: "ff00::/8"},
		{name: "ipv4 unspecified", cidrs: []string{"0.0.0.0/8"}, wantErr: "0.0.0.0/32"},
		{name: "ipv6 unspecified", cidrs: []string{"::/128"}, wantErr: "::/96"},
		{name: "loopback host", cidrs: []string{"127.0.0.1/32"}, wantErr: "loopback range 127.0.0.0/8"},
		{name: "loopback network", cidrs: []string{"127.0.0.0/8"}, wantErr: "loopback range 127.0.0.0/8"},
		{name: "covers loopback", cidrs: []string{"126.0.0.0/7"}, wantErr: "loopback range 127.0.0.0/8"},
		{name: "ipv6 loopback", cidrs: []string{"::1/128"}, wantErr: "loopback range ::1/128"},
		{name: "ipv4-mapped private", cidrs: []string{"::ffff:10.0.0.0/104"}, wantErr: "::ffff:0.0.0.0/96"},
		{name: "ipv4-mapped metadata", cidrs: []string{"::ffff:169.254.169.254/128"}, wantErr: "::ffff:0.0.0.0/96"},
		{name: "ipv4-compatible", cidrs: []string{"::a9fe:a9fe/128"}, wantErr: "::/96"},
		{name: "nat64 metadata", cidrs: []string{"64:ff9b::a9fe:a9fe/128"}, wantErr: "64:ff9b::/96"},
		{name: "local-use nat64", cidrs: []string{"64:ff9b:1::/48"}, wantErr: "64:ff9b:1::/48"},
		{name: "local-use nat64 metadata", cidrs: []string{"64:ff9b:1::a9fe:a9fe/128"}, wantErr: "64:ff9b:1::/48"},
		{name: "6to4 metadata", cidrs: []string{"2002:a9fe:a9fe::/48"}, wantErr: "2002::/16"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAllowedPrefixes(tc.cidrs)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseAllowedPrefixes(%q) error = %v, want containing %q", tc.cidrs, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAllowedPrefixes(%q): %v", tc.cidrs, err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ParseAllowedPrefixes(%q) = %v, want %v", tc.cidrs, got, tc.want)
			}
			for i, prefix := range got {
				if prefix.String() != tc.want[i] {
					t.Fatalf("ParseAllowedPrefixes(%q)[%d] = %s, want %s", tc.cidrs, i, prefix, tc.want[i])
				}
			}
		})
	}
}

func TestAllowlistHTTPSOnlyPermitsIP(t *testing.T) {
	prefixes, err := ParseAllowedPrefixes([]string{"192.168.50.10/32", "10.0.0.0/24", "fd00:1234::/48"})
	if err != nil {
		t.Fatalf("parse allowed prefixes: %v", err)
	}
	allowed := (*Allowlist)(nil).WithHTTPSOnly(prefixes)
	// Bypasses ParseAllowedPrefixes to prove reserved ranges never match.
	unsafe := (*Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	})
	tests := []struct {
		name    string
		ip      string
		allowed *Allowlist
		want    bool
	}{
		{name: "listed private ipv4", ip: "192.168.50.10", allowed: allowed, want: true},
		{name: "listed private ipv4 mapped", ip: "::ffff:192.168.50.10", allowed: allowed, want: true},
		{name: "listed range", ip: "10.0.0.200", allowed: allowed, want: true},
		{name: "listed ipv6 ula", ip: "fd00:1234::1", allowed: allowed, want: true},
		{name: "public still allowed", ip: "8.8.8.8", allowed: allowed, want: true},
		{name: "neighbor of listed host", ip: "192.168.50.11", allowed: allowed},
		{name: "outside listed range", ip: "10.0.1.1", allowed: allowed},
		{name: "rfc1918 10/8", ip: "10.43.0.1", allowed: allowed},
		{name: "other rfc1918", ip: "172.16.0.1", allowed: allowed},
		{name: "cgnat", ip: "100.64.0.1", allowed: allowed},
		{name: "metadata", ip: "169.254.169.254", allowed: allowed},
		{name: "loopback unlisted", ip: "127.0.0.1", allowed: allowed},
		{name: "unlisted ula", ip: "fd00:5678::1", allowed: allowed},
		{name: "no allowlist", ip: "192.168.50.10"},
		{name: "unsafe list private", ip: "10.43.0.1", allowed: unsafe, want: true},
		{name: "unsafe list metadata", ip: "169.254.169.254", allowed: unsafe},
		{name: "unsafe list mapped metadata", ip: "::ffff:169.254.169.254", allowed: unsafe},
		{name: "unsafe list azure wireserver", ip: "168.63.129.16", allowed: unsafe},
		{name: "unsafe list ipv6 link-local", ip: "fe80::1", allowed: unsafe},
		{name: "unsafe list multicast", ip: "224.0.0.1", allowed: unsafe},
		{name: "unsafe list ipv6 multicast", ip: "ff02::1", allowed: unsafe},
		{name: "unsafe list unspecified", ip: "0.0.0.0", allowed: unsafe},
		{name: "unsafe list ipv6 unspecified", ip: "::", allowed: unsafe},
		{name: "unsafe list nat64 metadata", ip: "64:ff9b::169.254.169.254", allowed: unsafe},
		{name: "unsafe list local-use nat64 metadata", ip: "64:ff9b:1::a9fe:a9fe", allowed: unsafe},
		{name: "unsafe list 6to4 private", ip: "2002:0a00:0001::", allowed: unsafe},
		{name: "unsafe list ipv4-compatible private", ip: "::10.0.0.1", allowed: unsafe},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("parse %s", tc.ip)
			}
			if got := tc.allowed.PermitsIP(ip, 443, false); got != tc.want {
				t.Fatalf("PermitsIP(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
	if unsafe.PermitsIP(nil, 443, false) {
		t.Fatal("invalid IP accepted")
	}
}

func TestAllowlistHTTPSOnlyNeverAdmitsPlainHTTP(t *testing.T) {
	endpoint, err := ParseAllowlist([]string{"10.0.9.9:8080"})
	if err != nil {
		t.Fatal(err)
	}
	merged := endpoint.WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")})
	listed := net.ParseIP("10.0.0.5")
	for _, port := range []uint16{80, 443, 8443} {
		if !merged.PermitsIP(listed, port, false) {
			t.Fatalf("PermitsIP(%s, %d) = false, want every port of an HTTPS-only prefix", listed, port)
		}
		if merged.Contains(listed, port) {
			t.Fatalf("Contains(%s, %d) = true; HTTPS-only prefixes must not admit plain HTTP", listed, port)
		}
	}
	if !merged.Contains(net.ParseIP("10.0.9.9"), 8080) {
		t.Fatal("merged list lost the endpoint entry")
	}
	onlyHTTPS := (*Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")})
	if onlyHTTPS.Configured() {
		t.Fatal("Configured() = true for HTTPS-only prefixes; plain HTTP hostnames would pass URL checks")
	}
	plainURL := &url.URL{Scheme: "http", Host: "10.0.0.5"}
	if onlyHTTPS.Contains(listed, URLPort(plainURL)) {
		t.Fatal("HTTPS-only prefix admitted a plain HTTP URL")
	}
	loopbackOnly := (*Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	if loopbackOnly.PermitsLocalhost(443) {
		t.Fatal("PermitsLocalhost() = true for an HTTPS-only prefix")
	}
}

func TestWithHTTPSOnlyCopies(t *testing.T) {
	endpoint, err := ParseAllowlist([]string{"10.0.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.WithHTTPSOnly(nil) != endpoint {
		t.Fatal("WithHTTPSOnly(nil) must return the receiver unchanged")
	}
	if (*Allowlist)(nil).WithHTTPSOnly(nil) != nil {
		t.Fatal("nil.WithHTTPSOnly(nil) must stay nil")
	}
	first := endpoint.WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")})
	second := first.WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("10.0.0.6/32")})
	for _, tc := range []struct {
		list *Allowlist
		ip   string
		want bool
	}{
		{list: endpoint, ip: "10.0.0.5"},
		{list: first, ip: "10.0.0.5", want: true},
		{list: first, ip: "10.0.0.6"},
		{list: second, ip: "10.0.0.5", want: true},
		{list: second, ip: "10.0.0.6", want: true},
		{list: second, ip: "10.0.9.9", want: true},
	} {
		if got := tc.list.PermitsIP(net.ParseIP(tc.ip), 443, false); got != tc.want {
			t.Fatalf("PermitsIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestTransportHTTPSOnlyPrefixesReachListedTLSServer(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plain.Close()
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	// ParseAllowedPrefixes rejects loopback; build the prefix directly so the
	// test can dial a local server without AllowLoopback.
	httpsOnly := (*Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	listed := trustingClient(t, server, NewTransport(TransportOptions{Allowlist: httpsOnly}))
	unlisted := trustingClient(t, server, NewTransport(TransportOptions{}))
	targets := map[string]string{
		"literal":  server.URL,
		"hostname": "https://" + net.JoinHostPort("localhost", serverURL.Port()),
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			if err := get(t, unlisted, target); !errors.Is(err, ErrBlockedAddress) {
				t.Fatalf("unlisted GET %s error = %v, want ErrBlockedAddress", target, err)
			}
			before := calls.Load()
			if err := get(t, listed, target); err != nil {
				t.Fatalf("allowlisted GET %s: %v", target, err)
			}
			if calls.Load() != before+1 {
				t.Fatalf("server calls = %d, want %d", calls.Load(), before+1)
			}
		})
	}
	t.Run("plain http stays blocked", func(t *testing.T) {
		before := calls.Load()
		err := get(t, listed, plain.URL)
		if !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("plain HTTP GET %s error = %v, want ErrBlockedAddress", plain.URL, err)
		}
		if calls.Load() != before {
			t.Fatal("plain HTTP request reached an HTTPS-only address")
		}
	})
}

func TestTransportHTTPSOnlyPrefixesStillBlockUnlistedAddresses(t *testing.T) {
	httpsOnly := (*Allowlist)(nil).WithHTTPSOnly([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("127.0.0.1/32"),
	})
	transport, ok := NewTransport(TransportOptions{Allowlist: httpsOnly}).(plainHTTPMarker)
	if !ok {
		t.Fatal("NewTransport did not return a plainHTTPMarker")
	}
	for _, addr := range []string{
		"10.43.0.1:443",
		"10.0.0.6:443",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fe80::1]:80",
		"192.168.1.1:443",
		"172.16.0.1:443",
		"100.64.0.1:443",
		"[::1]:443",
		"0.0.0.0:443",
		"224.0.0.1:443",
	} {
		t.Run(addr, func(t *testing.T) {
			conn, err := transport.DialContext(t.Context(), "tcp", addr)
			if err == nil {
				_ = conn.Close()
			}
			if !errors.Is(err, ErrBlockedAddress) {
				t.Fatalf("dial %s error = %v, want ErrBlockedAddress", addr, err)
			}
		})
	}
}

// trustingClient trusts server's certificate, which is valid for 127.0.0.1
// and example.com, so the hostname case verifies against example.com.
func trustingClient(t *testing.T, server *httptest.Server, roundTripper http.RoundTripper) *http.Client {
	t.Helper()
	marker, ok := roundTripper.(plainHTTPMarker)
	if !ok {
		t.Fatalf("NewTransport returned %T, want plainHTTPMarker", roundTripper)
	}
	serverTransport, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("test server transport is %T", server.Client().Transport)
	}
	tlsConfig := serverTransport.TLSClientConfig.Clone()
	tlsConfig.ServerName = "example.com"
	tlsConfig.MinVersion = tls.VersionTLS12
	marker.Transport.TLSClientConfig = tlsConfig
	return &http.Client{Transport: marker}
}

func get(t *testing.T, client *http.Client, target string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET %s status = %d, want %d", target, resp.StatusCode, http.StatusNoContent)
	}
	return nil
}

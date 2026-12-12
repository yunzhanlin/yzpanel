package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type webhookLoopbackAllowlist map[netip.AddrPort]struct{}

func parseWebhookLoopbackAllowlist(raw string) (webhookLoopbackAllowlist, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	endpoints := make(webhookLoopbackAllowlist)
	for _, entry := range strings.Split(raw, ",") {
		endpoint, err := netip.ParseAddrPort(strings.TrimSpace(entry))
		if err != nil || endpoint.Addr().Zone() != "" || !endpoint.Addr().Unmap().IsLoopback() || endpoint.Port() == 0 {
			return nil, errors.New("PANEL_WEBHOOK_LOOPBACK_ALLOWLIST 需要逗号分隔的回环 IP:端口（IPv6 使用方括号）")
		}
		endpoints[netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())] = struct{}{}
	}
	return endpoints, nil
}

func (local webhookLoopbackAllowlist) allows(ip netip.Addr, port uint16) bool {
	if ip.Zone() != "" {
		return false
	}
	_, allowed := local[netip.AddrPortFrom(ip.Unmap(), port)]
	return allowed
}

// The URL check rejects forbidden literals when saving a channel. Hostnames are
// resolved and checked only at delivery, using the same address for the dial.
func (local webhookLoopbackAllowlist) allowsURL(endpoint *url.URL) bool {
	ip, err := netip.ParseAddr(endpoint.Hostname())
	if err != nil {
		return true
	}
	port, _ := strconv.ParseUint(endpoint.Port(), 10, 16)
	if port == 0 {
		port = 443
		if endpoint.Scheme == "http" {
			port = 80
		}
	}
	return webhookPublicIP(ip) || local.allows(ip, uint16(port))
}

var webhookIPv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// Exclude special-purpose IPv4 and IPv6 ranges that IsGlobalUnicast accepts,
// including shared, documentation, benchmarking, and transition ranges.
var webhookSpecialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func webhookPublicIP(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !webhookIPv6GlobalUnicast.Contains(ip)) {
		return false
	}
	for _, prefix := range webhookSpecialRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var errWebhookDestinationDenied = errors.New("Webhook 目标地址不符合推送策略")

// A loopback exception applies only to the exact literal destination in the
// channel URL. DNS answers can never use the exception, even at that port.
func (local webhookLoopbackAllowlist) dialContext(
	resolve func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			portNumber, _ := strconv.ParseUint(port, 10, 16)
			if !webhookPublicIP(ip) && !local.allows(ip, uint16(portNumber)) {
				return nil, errWebhookDestinationDenied
			}
			return dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := resolve(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("推送地址解析失败")
		}
		for _, ip := range ips {
			if !webhookPublicIP(ip) {
				return nil, errWebhookDestinationDenied
			}
		}
		for _, ip := range ips {
			connection, err := dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return connection, nil
			}
		}
		return nil, errors.New("推送目标连接失败")
	}
}

func (local webhookLoopbackAllowlist) httpClient() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	// Use only checked socket destinations. The request keeps its original
	// hostname for TLS verification. Proxy and redirect handling stay off.
	transport := &http.Transport{
		DialContext:            local.dialContext(net.DefaultResolver.LookupNetIP, dialer.DialContext),
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestWebhookDialRejectsNonPublicDestinations(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{
		"0.3.4.5", "10.1.2.3", "100.64.1.2", "127.0.0.1", "169.254.1.2",
		"172.16.0.1", "192.0.2.1", "192.168.1.2", "198.18.1.2", "224.0.0.1", "240.0.0.1",
		"::1", "::ffff:10.1.2.3", "::ffff:127.0.0.1", "64:ff9b::a01:203",
		"2001:db8::1", "2002:a01:203::1", "3fff::1", "fd00::1", "fe80::1", "2001:4860::1%en0",
	} {
		t.Run(raw, func(t *testing.T) {
			resolve := func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr(raw)}, nil
			}
			dial := (webhookLoopbackAllowlist(nil)).dialContext(resolve, func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed a destination with a non-public address")
				return nil, errors.New("unexpected dial")
			})
			for _, address := range []string{net.JoinHostPort(raw, "443"), "hooks.example.test:443"} {
				if _, err := dial(ctx, "tcp", address); !errors.Is(err, errWebhookDestinationDenied) {
					t.Fatalf("destination %s returned %v", address, err)
				}
			}
		})
	}
}

func TestWebhookDialPinsPublicAddressesAndRechecksDNS(t *testing.T) {
	ctx := context.Background()
	var resolved int
	var dialed []string
	resolve := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "hooks.example.test" {
			t.Fatalf("unexpected resolver arguments %q %q", network, host)
		}
		resolved++
		if resolved == 1 {
			return []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("::ffff:93.184.215.14")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("fd00::1")}, nil
	}
	dial := (webhookLoopbackAllowlist(nil)).dialContext(resolve, func(_ context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		if network != "tcp" || address != "93.184.215.14:9444" {
			return nil, errors.New("fixture connection unavailable")
		}
		client, peer := net.Pipe()
		peer.Close()
		return client, nil
	})
	connection, err := dial(ctx, "tcp", "hooks.example.test:9444")
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if _, err = dial(ctx, "tcp", "hooks.example.test:9444"); !errors.Is(err, errWebhookDestinationDenied) {
		t.Fatalf("changed DNS answer returned %v", err)
	}
	if resolved != 2 || !slices.Equal(dialed, []string{"[2606:4700::1111]:9444", "93.184.215.14:9444"}) {
		t.Fatalf("resolver calls %d, dial arguments %v", resolved, dialed)
	}
}

func TestWebhookLoopbackAuthorizationRequiresExactLiteralEndpoint(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "127.0.0.1:0", "localhost:4443", "10.1.2.3:4443", "[::1%en0]:4443", "127.0.0.1:4443,"} {
		if _, err := parseWebhookLoopbackAllowlist(raw); err == nil {
			t.Errorf("accepted invalid operator config %q", raw)
		}
	}
	local, err := parseWebhookLoopbackAllowlist("127.0.0.1:4443, [::1]:80")
	if err != nil {
		t.Fatal(err)
	}
	var connected []string
	dial := local.dialContext(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}, func(_ context.Context, _ string, address string) (net.Conn, error) {
		connected = append(connected, address)
		client, peer := net.Pipe()
		peer.Close()
		return client, nil
	})
	for _, address := range []string{"hooks.example.test:4443", "127.0.0.1:4444", "127.0.0.2:4443", "[::ffff:127.0.0.1%en0]:4443"} {
		if _, err := dial(context.Background(), "tcp", address); !errors.Is(err, errWebhookDestinationDenied) {
			t.Errorf("unexpected result for %s: %v", address, err)
		}
	}
	for _, address := range []string{"[::ffff:127.0.0.1]:4443", "[::1]:80"} {
		conn, err := dial(context.Background(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if !slices.Equal(connected, []string{"127.0.0.1:4443", "[::1]:80"}) {
		t.Fatalf("unexpected connections %v", connected)
	}
}

func TestWebhookChannelRejectsUnsafeSaveAndRechecksRetainedCredentials(t *testing.T) {
	s, a := outboundFixture(t)
	input := NotificationChannelInput{Name: "fixture", Secret: "fixture-signing-secret", Enabled: true, Kinds: []string{"monitor"}}
	for _, raw := range []string{"https://192.168.1.2/hook", "http://127.0.0.1:4443/fixture-path", "https://[::ffff:127.0.0.1]:4443/fixture-path", "https://100.64.1.2/fixture-path"} {
		input.URL = raw
		if _, err := s.SaveNotificationChannel("", input); err == nil {
			t.Errorf("saved unauthorized URL %s", raw)
		}
	}
	input.URL = "https://hooks.example.test/fixture"
	public, err := s.SaveNotificationChannel("", input)
	if err != nil || !public.Enabled {
		t.Fatalf("public HTTPS channel was not saved: %v", err)
	}
	input.URL = "http://127.0.0.1/fixture-path"
	allowWebhookTestReceiver(t, s, "http://127.0.0.1:80")
	legacy, err := s.SaveNotificationChannel("", input)
	if err != nil {
		t.Fatal(err)
	}
	s.webhookLoopback = nil
	outboundEvent(t, s, "monitor")
	if err := s.QueueOutboundNotifications(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "hooks.example.test" {
			t.Error("sent a request for an endpoint that lost its local authorization")
			return nil, fmt.Errorf("unexpected request host %q", r.URL.Host)
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody, Header: make(http.Header)}, nil
	})}
	if err := a.dispatchOutbound(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	history, err := s.NotificationDeliveryHistory(legacy.ID)
	if err != nil || len(history) != 1 || history[0]["state"] != "pending" {
		t.Fatalf("legacy delivery state %v, %v", history, err)
	}
	deliveryError, _ := history[0]["error"].(string)
	if !strings.Contains(deliveryError, "推送策略") || strings.Contains(deliveryError, "fixture-path") {
		t.Fatalf("unexpected policy error %q", deliveryError)
	}
	pause := NotificationChannelInput{Name: legacy.Name, Kinds: legacy.Kinds, Revision: legacy.Revision}
	paused, err := s.SaveNotificationChannel(legacy.ID, pause)
	if err != nil || paused.Enabled {
		t.Fatalf("legacy channel could not be paused: %v", err)
	}
	pause.Enabled, pause.Revision = true, paused.Revision
	if _, err := s.SaveNotificationChannel(legacy.ID, pause); err == nil {
		t.Fatal("legacy channel was reenabled without local authorization")
	}
}

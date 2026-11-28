package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type notificationSMTPObservation struct {
	body string
	data int
	err  error
}

func notificationSMTPFixture(t *testing.T, mode, outcome string) (SMTPSettings, *x509.CertPool, <-chan notificationSMTPObservation) {
	t.Helper()
	cert, roots := smtpTestCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	results := make(chan notificationSMTPObservation, 1)
	go func() {
		var got notificationSMTPObservation
		defer func() { results <- got }()
		conn, err := listener.Accept()
		if err != nil {
			got.err = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		secured := mode == "tls"
		if secured {
			conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		}
		reader, writer := bufio.NewReader(conn), bufio.NewWriter(conn)
		write := func(text string) bool {
			if _, err = writer.WriteString(text); err == nil {
				err = writer.Flush()
			}
			if err != nil {
				got.err = err
				return false
			}
			return true
		}
		if !write("220 local notification fixture\r\n") {
			return
		}
		for {
			line, e := reader.ReadString('\n')
			if e != nil {
				if got.data == 0 && outcome != "rcpt_rejected" {
					got.err = e
				}
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if !secured {
					if !write("250-localhost\r\n250 STARTTLS\r\n") {
						return
					}
				} else if !write("250 localhost\r\n") {
					return
				}
			case strings.HasPrefix(line, "STARTTLS"):
				if !write("220 upgrade TLS\r\n") {
					return
				}
				conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				reader, writer = bufio.NewReader(conn), bufio.NewWriter(conn)
				secured = true
			case strings.HasPrefix(line, "MAIL FROM:"):
				if !secured {
					got.err = fmt.Errorf("plaintext MAIL")
					return
				}
				if !write("250 sender accepted\r\n") {
					return
				}
			case strings.HasPrefix(line, "RCPT TO:"):
				if outcome == "rcpt_rejected" {
					if !write("550 recipient rejected\r\n") {
						return
					}
				} else if !write("250 recipient accepted\r\n") {
					return
				}
			case strings.HasPrefix(line, "DATA"):
				got.data++
				if !write("354 send message\r\n") {
					return
				}
				var message strings.Builder
				for {
					part, e := reader.ReadString('\n')
					if e != nil {
						got.err = e
						return
					}
					if part == ".\r\n" {
						break
					}
					message.WriteString(part)
				}
				got.body = message.String()
				if outcome == "lost_ack" {
					return
				}
				if outcome == "data_rejected" {
					if !write("550 message rejected\r\n") {
						return
					}
				} else if !write("250 message queued\r\n") {
					return
				}
			case strings.HasPrefix(line, "QUIT"):
				write("221 goodbye\r\n")
				return
			default:
				got.err = fmt.Errorf("unexpected SMTP fixture command")
				return
			}
		}
	}()
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return SMTPSettings{Host: "127.0.0.1", Port: port, Mode: mode, From: "sender@example.test", Enabled: true}, roots, results
}

func TestNotificationMailVerifiedSMTPAcceptanceRejectionAndLostAcknowledgement(t *testing.T) {
	for _, mode := range []string{"tls", "starttls"} {
		for _, outcome := range []string{"accepted", "data_rejected", "rcpt_rejected", "lost_ack"} {
			t.Run(mode+"/"+outcome, func(t *testing.T) {
				s := testStore(t)
				configureNotificationMail(t, s, true)
				id := addMailLogin(t, s)
				settings, roots, results := notificationSMTPFixture(t, mode, outcome)
				if _, err := s.saveSMTPSettings(smtpSettingsInput{SMTPSettings: settings}, "test-admin"); err != nil {
					t.Fatal(err)
				}
				sender := func(ctx context.Context, v SMTPSettings, p, r, subject, body string) error {
					return smtpDeliver(ctx, v, p, r, subject, body, roots)
				}
				if err := s.deliverNextNotificationMail(context.Background(), sender); err != nil {
					t.Fatal(err)
				}
				// The second pass must not open another connection after any outcome.
				if err := s.deliverNextNotificationMail(context.Background(), func(context.Context, SMTPSettings, string, string, string, string) error {
					t.Error("SMTP side effect replayed")
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				rows, err := s.NotificationDeliveries()
				want := map[string]string{"accepted": "accepted", "data_rejected": "failed", "rcpt_rejected": "failed", "lost_ack": "uncertain"}[outcome]
				if err != nil || len(rows) != 1 || rows[0].State != want {
					t.Fatal(rows, want, err)
				}
				select {
				case got := <-results:
					if got.err != nil {
						t.Fatal(got.err)
					}
					if outcome == "rcpt_rejected" {
						if got.data != 0 {
							t.Fatal("DATA sent after recipient rejection")
						}
					} else if got.data != 1 || !strings.Contains(got.body, id) || !strings.Contains(got.body, "alerts@example.test") || !strings.Contains(got.body, "=?utf-8?q?") {
						t.Fatal("verified TLS message missing controlled content", got.data)
					}
				case <-time.After(6 * time.Second):
					t.Fatal("SMTP fixture did not finish")
				}
			})
		}
	}
}

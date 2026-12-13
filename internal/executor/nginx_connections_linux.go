package executor

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (s *Service) privateStatusDir(create bool) bool {
	if s.Config.SystemRoot != "/" {
		return false
	}
	parent, err := openMariaDBCredentialRoot(filepath.Dir(nginxStatusDir))
	if err != nil {
		return false
	}
	defer parent.Close()
	if create {
		if err = os.Mkdir(nginxStatusDir, 0700); err != nil && !os.IsExist(err) {
			return false
		}
	}
	dir, err := openMariaDBCredentialChild(parent, filepath.Base(nginxStatusDir), true)
	if err != nil {
		return false
	}
	dir.Close()
	return true
}

func (s *Service) prepareStatusSocket() bool {
	if !s.privateStatusDir(true) {
		return false
	}
	_, err := os.Lstat(nginxStatusSocket)
	return os.IsNotExist(err)
}

func (s *Service) nginxConnections(ctx context.Context) map[string]uint64 {
	if !s.privateStatusDir(false) {
		return nil
	}
	st, err := os.Lstat(nginxStatusSocket)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	// Never follow redirects or consult the environment's HTTP proxy.
	transport := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", nginxStatusSocket)
		}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/status", nil)
	if err != nil {
		return nil
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil || len(body) > 1024 {
		return nil
	}
	return parseNginxConnections(string(body))
}

func parseNginxConnections(body string) map[string]uint64 {
	f := strings.Fields(body)
	if len(f) != 16 || f[0] != "Active" || f[1] != "connections:" || strings.Join(f[3:7], " ") != "server accepts handled requests" || f[10] != "Reading:" || f[12] != "Writing:" || f[14] != "Waiting:" {
		return nil
	}
	out := map[string]uint64{}
	for key, i := range map[string]int{"active": 2, "accepts": 7, "handled": 8, "requests": 9, "reading": 11, "writing": 13, "waiting": 15} {
		n, err := strconv.ParseUint(f[i], 10, 53)
		if err != nil {
			return nil
		}
		out[key] = n
	}
	return out
}

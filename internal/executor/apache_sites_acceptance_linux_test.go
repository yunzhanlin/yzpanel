//go:build linux

package executor

import (
	"encoding/json"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Opt-in only on an isolated installed Linux VM with an explicitly selected
// disposable PHP site. Exercise real Apache authorization merging and FPM;
// the shared Apache config, running service, and Core site settings are untouched.
func TestApacheRenderedConfigRealHTTPPreservesHiddenDirectoryDenial(t *testing.T) {
	id := os.Getenv("PANEL_APACHE_RENDER_ACCEPT_SITE")
	if id == "" {
		t.Skip("isolated real Apache/PHP site required")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("root and explicit isolated site required")
	}
	data, err := os.ReadFile(filepath.Join(phpConfigRoot, "bindings", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var site core.Site
	if err = json.Unmarshal(data, &site); err != nil || site.ID != id || site.PHPVersionID == "" {
		t.Fatal("missing exact site PHP binding", err)
	}
	release, err := apacheRelease()
	if err != nil {
		t.Fatal(err)
	}
	public := filepath.Join("/srv/panel/sites", id, "public")
	if err = ordinary(public, true); err != nil {
		t.Fatal(err)
	}
	nonce := "panel-accept-" + core.ID()
	hidden := "." + nonce
	if err = os.Mkdir(filepath.Join(public, hidden), 0755); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(filepath.Join(public, hidden))
	if err = os.Chmod(filepath.Join(public, hidden), 0755); err != nil {
		t.Fatal(err)
	}
	marker := "native-apache-" + nonce
	files := map[string]string{
		nonce + ".php":                      "<?php echo '" + marker + "';",
		nonce + ".PHP":                      "harmless unsupported source fixture",
		nonce + ".phtml":                    "harmless unsupported source fixture",
		nonce + ".phar":                     "harmless unsupported source fixture",
		nonce + ".html":                     "native Apache custom index",
		hidden + ".php":                     "<?php echo 'hidden basename must not execute';",
		filepath.Join(hidden, "inside.php"): "<?php echo 'hidden directory must not execute';",
		filepath.Join(hidden, "inside.txt"): "hidden directory must not serve",
	}
	for name, body := range files {
		path := filepath.Join(public, name)
		f, er := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if er != nil {
			t.Fatal(er)
		}
		defer os.Remove(path)
		if er = f.Chmod(0644); er != nil {
			f.Close()
			t.Fatal(er)
		}
		_, er = f.WriteString(body)
		closeErr := f.Close()
		if er != nil || closeErr != nil {
			t.Fatal(er, closeErr)
		}
	}
	site.Status = "running"
	// Custom PHP settings are part of the real pool/socket identity. Retain
	// them when replacing only this standalone server's index configuration.
	site.Settings = core.SiteSettings{WebServer: "apache", PHP: site.Settings.PHP, IndexFiles: []string{nonce + ".html"}}
	if _, err = os.Stat(poolSocket(site)); err != nil {
		t.Fatal("selected actual PHP pool socket missing", err)
	}
	config, count, err := renderApacheSitesForRelease(release, []core.Site{site}, "/srv/panel/sites")
	if err != nil || count != 1 {
		t.Fatal(count, err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	tmp := t.TempDir()
	config = strings.ReplaceAll(config, "127.0.0.1:19080", "127.0.0.1:"+strconv.Itoa(port))
	config = strings.ReplaceAll(config, "PidFile /run/panel-apache.pid", "PidFile "+strconv.Quote(filepath.Join(tmp, "httpd.pid")))
	config = strings.ReplaceAll(config, "ErrorLog /var/log/apache2/panel-error.log", "ErrorLog "+strconv.Quote(filepath.Join(tmp, "error.log")))
	config = strings.ReplaceAll(config, "/var/log/apache2/panel-"+site.ID, filepath.Join(tmp, "site"))
	configPath := filepath.Join(tmp, "httpd.conf")
	if err = os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if output, er := exec.Command(release.CLI(), "-t", "-f", configPath).CombinedOutput(); er != nil {
		t.Fatal("actual Apache rejected rendered config", er, string(output))
	}
	output, err := os.OpenFile(filepath.Join(tmp, "process.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	cmd := exec.Command(release.CLI(), "-DFOREGROUND", "-f", configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = output, output
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
	}()
	address := "127.0.0.1:" + strconv.Itoa(port)
	deadline := time.Now().Add(10 * time.Second)
	for {
		connection, er := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if er == nil {
			connection.Close()
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(tmp, "process.log"))
			t.Fatal("actual standalone Apache did not listen", string(log))
		}
		time.Sleep(50 * time.Millisecond)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for _, test := range []struct {
		path string
		code int
		body string
	}{
		{"/", 200, "native Apache custom index"},
		{"/" + nonce + ".php", 200, marker},
		{"/" + nonce + ".PHP", 403, ""},
		{"/" + nonce + ".phtml", 403, ""},
		{"/" + nonce + ".phar", 403, ""},
		{"/" + hidden + ".php", 403, ""},
		{"/" + hidden + "/inside.php", 403, ""},
		{"/" + hidden + "/inside.txt", 403, ""},
		// Apache or FPM may reject extra PATH_INFO with 404 or 403. Both
		// satisfy the contract only when the PHP marker is absent.
		{"/" + nonce + ".php/extra", 0, ""},
	} {
		t.Run(test.path, func(t *testing.T) {
			request, er := http.NewRequest("GET", "http://"+address+test.path, nil)
			if er != nil {
				t.Fatal(er)
			}
			request.Host = site.Domain
			response, er := client.Do(request)
			if er != nil {
				t.Fatal(er)
			}
			body, er := io.ReadAll(io.LimitReader(response.Body, 65536))
			response.Body.Close()
			statusOK := response.StatusCode == test.code
			if test.code == 0 {
				statusOK = response.StatusCode == 403 || response.StatusCode == 404
			}
			if er != nil || !statusOK || (test.body != "" && string(body) != test.body) {
				t.Fatal("real Apache/FPM behavior differs", response.StatusCode, er, string(body))
			}
			if (test.code >= 400 || test.code == 0) && (strings.Contains(string(body), marker) || strings.Contains(string(body), "must not") || strings.Contains(string(body), "harmless unsupported")) {
				t.Fatal("denial body exposed the fixture")
			}
		})
	}
	for _, host := range []string{"unmatched-" + core.ID() + ".invalid", "removed." + site.Domain} {
		t.Run("unmatched-host="+host, func(t *testing.T) {
			for _, path := range []string{"/", "/" + nonce + ".php"} {
				request, er := http.NewRequest("GET", "http://"+address+path, nil)
				if er != nil {
					t.Fatal(er)
				}
				request.Host = host
				response, er := client.Do(request)
				if er != nil {
					t.Fatal(er)
				}
				body, er := io.ReadAll(io.LimitReader(response.Body, 65536))
				response.Body.Close()
				if er != nil || response.StatusCode != 403 || strings.Contains(string(body), marker) || strings.Contains(string(body), "native Apache custom index") {
					t.Fatal("unmatched or removed Host reached a peer website", response.StatusCode, er, string(body))
				}
			}
		})
	}
	if !t.Failed() {
		t.Log(fmt.Sprintf("real Apache %s and selected FPM socket: ordered index, execution, scripts, hidden paths and PATH_INFO passed", release.Version))
	}
}

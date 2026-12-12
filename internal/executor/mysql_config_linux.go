//go:build linux

package executor

import (
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"

	"golang.org/x/sys/unix"
)

func mysqlConfigurationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/databases/instances/{id}/configuration", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, 404, map[string]string{"error": "MySQL 实例不存在"})
			return
		}
		dir, err := openManagedMySQLConfig(id)
		if err != nil {
			respond(w, 404, map[string]string{"error": "MySQL 实例目录不可核对"})
			return
		}
		defer dir.Close()

		var original, latest mysqlManifest
		if err := readPrivateMySQLJSONAt(dir, "instance.json", 4096, &original); err != nil ||
			!original.Ready || !core.ValidDatabaseServer(original.Server) || original.Server.ID != id ||
			original.LastPortJobID != "" && !core.ValidID(original.LastPortJobID) {
			respond(w, 409, map[string]string{"error": "MySQL 实例清单不可核对"})
			return
		}
		snapshot := inspectManagedMySQLConfig(dir, original)
		if err := readPrivateMySQLJSONAt(dir, "instance.json", 4096, &latest); err != nil || latest != original {
			respond(w, 409, map[string]string{"error": "MySQL 实例在读取期间变化"})
			return
		}
		respond(w, 200, snapshot)
	})
}

func inspectManagedMySQLConfig(dir *os.File, manifest mysqlManifest) core.MySQLConfigSnapshot {
	server := manifest.Server
	snapshot := core.MySQLConfigSnapshot{ServerID: server.ID, ReleaseID: server.ReleaseID, State: "unavailable", StartupPort: server.Port}
	release, ok := runtimecatalog.Find(server.ReleaseID)
	if !ok {
		return snapshot
	}
	fd, err := unix.Openat(int(dir.Fd()), "my.cnf", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return snapshot
	}
	file := os.NewFile(uintptr(fd), "my.cnf")
	defer file.Close()
	var st unix.Stat_t
	const limit = 16 * 1024
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 ||
		st.Nlink != 1 || st.Mode&0777 != 0640 && st.Mode&0777 != 0600 || st.Size < 1 || st.Size > limit {
		return snapshot
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) != int(st.Size) {
		return snapshot
	}
	snapshot.State = "differs"
	content := string(raw)
	for line := range strings.SplitSeq(content, "\n") {
		value, found := strings.CutPrefix(line, "port=")
		if !found {
			continue
		}
		port, err := strconv.Atoi(value)
		if err != nil || !core.ValidMySQLInstancePort(port) || port != server.Port && manifest.LastPortJobID == "" {
			return snapshot
		}
		server.Port = port
		// Only expose bytes matching the closed, generated base option file.
		if content == managedMySQLConfig(server, release) {
			snapshot.State, snapshot.FilePort, snapshot.Content = "ready", port, content
		}
		return snapshot
	}
	return snapshot
}

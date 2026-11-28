//go:build linux

package executor

import (
	"io"
	"local/panel/internal/core"
	"mime"
	"net/http"
	"strconv"
	"time"
)

func mariaDBBackupDownloadRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/mariadb/backups/{instance}/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		size, e := strconv.ParseInt(q.Get("bytes"), 10, 64)
		if e != nil {
			respond(w, 400, map[string]string{"error": "MariaDB 备份大小无效"})
			return
		}
		expected := core.MariaDBBackup{ID: r.PathValue("id"), InstanceID: r.PathValue("instance"), DatabaseID: q.Get("database_id"), DatabaseName: q.Get("database_name"), Version: q.Get("version"), Bytes: size, SHA256: q.Get("sha256")}
		file, actual, e := openVerifiedMariaDBBackup(r.Context(), expected)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		defer file.Close()
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
		w.Header().Set("Content-Type", "application/sql")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": actual.DatabaseName + "-" + actual.ID[:8] + ".sql"}))
		w.Header().Set("Content-Length", strconv.FormatInt(actual.Bytes, 10))
		w.Header().Set("X-Content-SHA256", actual.SHA256)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.CopyN(w, file, actual.Bytes)
	})
}

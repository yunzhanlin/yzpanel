package executor

import (
	"fmt"

	"local/panel/internal/core"
)

func renderPhpMyAdminPanelPortal(site core.Site) string {
	return fmt.Sprintf(`  client_max_body_size 256m;
  location / {
    proxy_pass http://127.0.0.1:19100;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header %s %s;
    proxy_set_header Authorization "";
    proxy_hide_header X-Panel-Config;
    proxy_connect_timeout 3s;
    proxy_read_timeout 90s;
  }
`, core.PhpMyAdminPanelHeader, site.ID)
}

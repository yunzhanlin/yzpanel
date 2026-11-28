package core

import (
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
)

// Serve precompressed, content-hashed frontend assets so the first visit to a
// remote panel does not transfer the full uncompressed JavaScript bundle.
func panelStaticHandler(root string) http.Handler {
	plain := http.FileServer(http.Dir(root))
	retained := indexRetainedPanelAssets(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		ext := path.Ext(clean)
		if !strings.HasPrefix(clean, "/assets/") || (ext != ".js" && ext != ".css" && ext != ".woff2") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
			plain.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if clean != r.URL.Path || strings.Contains(strings.TrimPrefix(clean, "/assets/"), "/") {
			http.NotFound(w, r)
			return
		}
		name := path.Base(clean)
		candidates := retained[name]
		for _, candidate := range candidates {
			if candidate.sha != candidates[0].sha {
				http.Error(w, "asset identity conflict", http.StatusServiceUnavailable)
				return
			}
		}
		var asset, compressed *os.File
		if web, err := os.OpenRoot(root); err == nil {
			asset, _ = openOrdinaryPanelAsset(web, "assets/"+name, false)
			if asset != nil && acceptsGzip(r.Header.Get("Accept-Encoding")) {
				compressed, _ = openOrdinaryPanelAsset(web, "assets/"+name+".gz", false)
			}
			web.Close()
		}
		if asset == nil {
			for _, candidate := range candidates {
				asset, _ = candidate.open(false)
				if asset != nil {
					if acceptsGzip(r.Header.Get("Accept-Encoding")) {
						compressed, _ = candidate.open(true)
					}
					break
				}
			}
		}
		if asset == nil {
			http.NotFound(w, r)
			return
		}
		defer asset.Close()
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("Content-Type", mime.TypeByExtension(ext))
		file := asset
		if compressed != nil {
			defer compressed.Close()
			file = compressed
			w.Header().Set("Content-Encoding", "gzip")
		}
		info, err := file.Stat()
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, name, info.ModTime(), file)
	})
}

func acceptsGzip(header string) bool {
	for _, encoding := range strings.Split(header, ",") {
		parts := strings.Split(strings.TrimSpace(encoding), ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), "gzip") {
			continue
		}
		for _, parameter := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.EqualFold(strings.TrimSpace(key), "q") {
				quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				return err == nil && quality > 0
			}
		}
		return true
	}
	return false
}

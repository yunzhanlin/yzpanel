package core

import (
	"strconv"
	"strings"
)

// All values are single literal tokens. Empty means no managed directive.
type NginxHTTPSettings struct {
	Keepalive    string `json:"keepalive_timeout"`
	Gzip         string `json:"gzip"`
	GzipMin      string `json:"gzip_min_length"`
	GzipLevel    string `json:"gzip_comp_level"`
	BodyLimit    string `json:"client_max_body_size"`
	Bucket       string `json:"server_names_hash_bucket_size"`
	HeaderBuffer string `json:"client_header_buffer_size"`
	BodyBuffer   string `json:"client_body_buffer_size"`
}

func (s *NginxHTTPSettings) Fields() map[string]*string {
	return map[string]*string{
		"keepalive_timeout": &s.Keepalive, "gzip": &s.Gzip, "gzip_min_length": &s.GzipMin,
		"gzip_comp_level": &s.GzipLevel, "client_max_body_size": &s.BodyLimit, "server_names_hash_bucket_size": &s.Bucket,
		"client_header_buffer_size": &s.HeaderBuffer, "client_body_buffer_size": &s.BodyBuffer,
	}
}
func ValidNginxHTTPValue(key, value string) bool {
	if value == "" || len(value) > 12 {
		return false
	}
	if key == "gzip" {
		return value == "on" || value == "off"
	}
	number := value
	scale := 1
	switch key {
	case "keepalive_timeout":
		number = strings.TrimSuffix(value, "s")
	case "gzip_min_length", "client_max_body_size", "client_header_buffer_size", "client_body_buffer_size":
		switch value[len(value)-1] {
		case 'K', 'k':
			scale = 1024
			number = value[:len(value)-1]
		case 'M', 'm':
			scale = 1 << 20
			number = value[:len(value)-1]
		}
	}
	v, err := strconv.Atoi(number)
	if err != nil || v < 0 || v > 1<<30 || strconv.Itoa(v) != number {
		return false
	}
	n := int64(v) * int64(scale)
	switch key {
	case "keepalive_timeout":
		return n <= 3600
	case "gzip_comp_level":
		return n >= 1 && n <= 9
	case "gzip_min_length":
		return n <= 16<<20
	case "client_max_body_size":
		return n >= 1 && n <= 1024<<20
	case "server_names_hash_bucket_size":
		return n >= 32 && n <= 8192
	case "client_header_buffer_size", "client_body_buffer_size":
		return n >= 512 && n <= 1<<20
	}
	return false
}
func (s NginxHTTPSettings) Valid() bool {
	for k, v := range s.Fields() {
		if *v != "" && !ValidNginxHTTPValue(k, *v) {
			return false
		}
	}
	return true
}

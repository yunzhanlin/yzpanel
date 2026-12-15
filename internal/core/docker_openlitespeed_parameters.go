package core

import (
	"strconv"
	"strings"
)

// Reserved outside the site name grammar, so recovery cannot select a vhost.
const OpenLiteSpeedMain = "@server"

type OpenLiteSpeedParameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (p OpenLiteSpeedParameter) Valid() bool {
	v := p.Value
	min, max := 1, 0
	switch p.Name {
	case "enableGzipCompress":
		min, max = 0, 1
	case "gzipCompressLevel":
		min, max = 1, 9
	case "rollingSize":
		if !strings.HasSuffix(v, "M") {
			return false
		}
		v = strings.TrimSuffix(v, "M")
		max = 1024
	case "maxConnections", "maxSSLConnections":
		max = 100000
	case "connTimeout":
		max = 3600
	case "maxKeepAliveReq":
		max = 100000
	default:
		return false
	}
	n, err := strconv.Atoi(v)
	return err == nil && n >= min && n <= max && strconv.Itoa(n) == v
}

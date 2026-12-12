//go:build linux

package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

func diagnosisPath(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	clean := strings.TrimSuffix(value, "/")
	if clean == "" {
		clean = "/"
	}
	if len(value) > 512 || !utf8.ValidString(value) || !strings.HasPrefix(value, "/") ||
		strings.ContainsAny(value, "?#%\\") || strings.Contains(value, "//") ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 || path.Clean(clean) != clean ||
		strings.HasPrefix(value, "/__panel_health_") {
		return "", errors.New("请输入该网站的绝对路径，不含查询参数、片段或编码分隔符")
	}
	return value, nil
}

func diagnosisOrder(symptom string) ([]string, error) {
	common := []string{"binding", "http", "dns", "tls_certificate", "nginx", "files"}
	var first string
	switch symptom {
	case "", "all":
		return common, nil
	case "timeout":
		first = "dns"
	case "https":
		first = "tls_certificate"
	case "permission":
		first = "files"
	case "not-found", "server-error", "slow":
		first = "http"
	default:
		return nil, errors.New("未知的网站故障现象")
	}
	ordered := []string{first}
	for _, item := range common {
		if item != first {
			ordered = append(ordered, item)
		}
	}
	return ordered, nil
}

func diagnosisHTTP(ctx context.Context, client *http.Client, domain, probePath string, secure bool) (*http.Response, int64, error) {
	endpoint := url.URL{Scheme: "http", Host: "127.0.0.1:19101", Path: probePath}
	if secure {
		endpoint.Scheme = "https"
		endpoint.Host = "127.0.0.1:19102"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Host = domain
	start := time.Now()
	response, err := client.Do(req)
	return response, time.Since(start).Milliseconds(), err
}

func diagnosisHTTPResult(status int, elapsed int64, err error) map[string]any {
	if err != nil {
		return map[string]any{"ok": false, "verdict": "fail", "response_ms": elapsed,
			"detail": "站点入口未能返回 HTTP 响应。检查入口服务、监听和连接超时。"}
	}
	verdict := "fail"
	var detail string
	switch {
	case status >= 200 && status < 300 && elapsed < 1500:
		verdict, detail = "pass", "站点返回成功响应。"
	case status >= 200 && status < 300:
		verdict, detail = "warn", "站点可用，但响应首部超过 1.5 秒。可查看慢请求和后端负载。"
	case status >= 300 && status < 400:
		verdict, detail = "warn", "站点返回重定向。请核对目标协议和域名。"
	case status == http.StatusForbidden:
		detail = "请求被拒绝。检查网站文件权限、访问规则和防火墙日志。"
	case status == http.StatusNotFound:
		detail = "测试路径不存在。检查站点绑定、运行目录和 URL 改写。"
	case status == http.StatusBadGateway:
		detail = "入口无法从后端取得有效响应。检查 PHP-FPM 或反向代理服务与套接字。"
	case status == http.StatusServiceUnavailable:
		detail = "服务暂时不可用。检查维护状态、运行池和服务器资源。"
	case status == http.StatusGatewayTimeout:
		detail = "后端响应超时。检查慢请求、数据库和上游服务。"
	case status >= 500:
		detail = "站点返回服务器错误。检查网站和应用错误日志。"
	default:
		detail = "站点拒绝了测试请求。请核对路径和访问策略。"
	}
	return map[string]any{"ok": verdict == "pass", "verdict": verdict, "status": status, "response_ms": elapsed, "detail": detail}
}

func diagnosisHealthIdentity(response *http.Response, siteID string) string {
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 129))
	identity := string(body)
	digest, found := strings.CutPrefix(identity, "panel:"+siteID+":")
	decoded, digestErr := hex.DecodeString(digest)
	if err != nil || !found || digestErr != nil || len(decoded) != 32 ||
		response.Header.Get("X-Panel-Config") != core.Hash(identity) {
		return ""
	}
	return identity
}

func diagnosisSiteHTTP(ctx context.Context, client *http.Client, site core.Site, probePath, bindingIdentity string) map[string]any {
	response, elapsed, err := diagnosisHTTP(ctx, client, site.Domain, probePath, false)
	if err != nil {
		return diagnosisHTTPResult(0, elapsed, err)
	}
	response.Body.Close()
	status := response.StatusCode
	if site.Settings.TLS == nil || bindingIdentity == "" || status < 200 || status >= 400 {
		return diagnosisHTTPResult(status, elapsed, nil)
	}
	pathURL := url.URL{Path: probePath}
	expected := siteHTTPSRedirect(site, site.Domain, pathURL.EscapedPath())
	if status != http.StatusMovedPermanently || response.Header.Get("Location") != expected {
		return map[string]any{"ok": false, "verdict": "fail", "status": status, "response_ms": elapsed,
			"detail": "HTTP 响应与站点配置的 HTTPS 跳转不一致。请检查域名、端口和路径。"}
	}

	// The redirect is only compared. The second request always goes to the
	// panel's fixed HTTPS listener using the selected certificate and site name.
	failed := func(detail string) map[string]any {
		return map[string]any{"ok": false, "verdict": "fail", "redirect_status": status, "response_ms": elapsed, "detail": detail}
	}
	secure, err := siteHTTPSClient(site, site.Domain)
	if err != nil {
		return failed("HTTP 按配置跳转，但站点绑定的 HTTPS 证书无法验证。")
	}
	defer secure.CloseIdleConnections()
	health, _, err := diagnosisHTTP(ctx, secure, site.Domain, siteHealthPath(site), true)
	if err != nil || diagnosisHealthIdentity(health, site.ID) != bindingIdentity {
		return failed("HTTP 按配置跳转，但 HTTPS 入口无法通过证书与站点身份校验。")
	}
	secureResponse, secureElapsed, err := diagnosisHTTP(ctx, secure, site.Domain, probePath, true)
	elapsed += secureElapsed
	if err != nil {
		return failed("HTTP 按配置跳转，但 HTTPS 路径未返回响应。")
	}
	secureResponse.Body.Close()
	result := diagnosisHTTPResult(secureResponse.StatusCode, elapsed, nil)
	result["detail"] = "HTTP 按配置跳转。HTTPS 结果：" + result["detail"].(string)
	result["redirect_status"] = status
	result["response_protocol"] = "HTTPS"
	return result
}

func diagnosisDNS(ctx context.Context, domain string) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	addresses, err := net.DefaultResolver.LookupHost(ctx, domain)
	return diagnosisDNSResult(addresses, time.Since(start), err)
}

func diagnosisDNSResult(addresses []string, elapsed time.Duration, err error) map[string]any {
	result := map[string]any{"ok": false, "verdict": "fail", "dns_ms": elapsed.Milliseconds()}
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &dns) && dns.IsTimeout:
		result["reason_code"] = "timeout"
		result["detail"] = "域名解析超时。请核对本机 DNS 解析器和网络。"
	case dns != nil && dns.IsNotFound, err == nil && len(addresses) == 0:
		result["reason_code"] = "no-address"
		result["detail"] = "本机解析器未返回地址。请核对站点的 A 和 AAAA 记录。"
	case err != nil:
		result["reason_code"] = "resolver-error"
		result["detail"] = "本机解析器未能完成查询。请核对解析器配置。"
	default:
		result["ok"], result["verdict"] = true, "pass"
		result["detail"] = "本机解析器返回了域名地址。"
		if len(addresses) > 32 {
			addresses = addresses[:32]
			result["addresses_truncated"] = true
		}
		result["addresses"] = addresses
	}
	return result
}

func diagnosisTLS(ctx context.Context, domain string) map[string]any {
	// Production always uses the registered site name for both SNI and peer
	// verification. Keep the default root store and never retry unverified.
	configuration := &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12}
	return diagnosisTLSProbe(ctx, net.JoinHostPort(domain, "443"), configuration)
}

func diagnosisTLSProbe(ctx context.Context, address string, configuration *tls.Config) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: configuration}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return diagnosisTLSFailure(err, time.Now())
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return diagnosisTLSFailure(errors.New("missing verified peer chain"), time.Now())
	}
	certificate := state.PeerCertificates[0]
	verdict := "pass"
	detail := "已验证证书链及站点域名。"
	if time.Until(certificate.NotAfter) < 14*24*time.Hour {
		verdict, detail = "warn", "证书在 14 天内到期，请检查续签。"
	}
	return map[string]any{"valid": true, "verdict": verdict, "detail": detail,
		"not_before": certificate.NotBefore.UTC().Format(time.RFC3339),
		"not_after":  certificate.NotAfter.UTC().Format(time.RFC3339),
		"issuer":     certificate.Issuer.String(), "tls_version": tls.VersionName(state.Version),
		"tls_peer": conn.RemoteAddr().String()}
}

func diagnosisTLSFailure(err error, now time.Time) map[string]any {
	var host x509.HostnameError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var timeout net.Error
	reason, detail := "handshake-failed", "HTTPS 握手失败。请检查 443 监听、TLS 协议设置和入口日志。"
	switch {
	case errors.As(err, &host):
		reason, detail = "hostname-mismatch", "证书与站点域名不匹配。请核对证书的备用名称和 HTTPS 虚拟主机。"
	case errors.As(err, &unknown):
		reason, detail = "untrusted-chain", "证书链无法由服务器信任库验证。请核对中间证书和信任根。"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired && invalid.Cert != nil:
		if now.Before(invalid.Cert.NotBefore) {
			reason, detail = "certificate-not-yet-valid", "证书尚未生效。请核对证书生效时间和服务器时钟。"
		} else {
			reason, detail = "certificate-expired", "证书链中的证书已到期。请核对证书续签和证书链部署。"
		}
	case errors.As(err, &invalid):
		reason, detail = "invalid-certificate", "证书链校验失败。请核对签发方式、证书用途和入口配置。"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		reason, detail = "timeout", "连接或 TLS 握手超时。请核对域名解析、443 监听和网络连通性。"
	}
	return map[string]any{"valid": false, "verdict": "fail", "reason_code": reason, "detail": detail}
}

func (s *Service) diagnoseNginxConfig(ctx context.Context) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := s.checkNginxConfig(ctx)
	if len(output) > 4096 {
		output = output[:4096]
	}
	var exit *exec.ExitError
	var result map[string]any
	switch {
	case err == nil:
		result = diagnosisVerdict("pass", "Nginx 当前配置通过语法检查。")
	case errors.Is(err, context.DeadlineExceeded):
		result = diagnosisVerdict("warn", "Nginx 配置检查超时。请稍后重试，或在服务器上查看语法检查结果。")
		result["reason_code"] = "timeout"
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		result = diagnosisVerdict("fail", "Nginx 当前配置未通过语法检查。")
	case errors.Is(err, context.Canceled):
		result = diagnosisVerdict("warn", "Nginx 配置检查已取消。请重新运行诊断。")
		result["reason_code"] = "canceled"
	default:
		result = diagnosisVerdict("warn", "无法完成 Nginx 配置检查。请核对受管运行版本、配置和服务器资源。")
		result["reason_code"] = "unavailable"
	}
	result["output"] = output
	return result
}

func (s *Service) moduleDiagnosis(ctx context.Context, input core.AppModuleInput) (any, error) {
	return s.diagnoseSite(ctx, input, func() map[string]any { return s.diagnoseNginxConfig(ctx) })
}

func (s *Service) diagnoseSite(ctx context.Context, input core.AppModuleInput, nginxCheck func() map[string]any) (any, error) {
	probePath, err := diagnosisPath(input.Path)
	if err != nil {
		return nil, err
	}
	order, err := diagnosisOrder(input.DiagnosisSymptom)
	if err != nil {
		return nil, err
	}
	files, err := s.openFiles(input.SiteID)
	if err != nil {
		return nil, err
	}
	defer files.Close()
	raw, err := files.root.ReadFile(".panel-site.json")
	if err != nil {
		return nil, err
	}
	var marker struct {
		ID     string `json:"id"`
		Domain string `json:"domain"`
	}
	if json.Unmarshal(raw, &marker) != nil || marker.ID != input.SiteID || !core.ValidDomain(marker.Domain) {
		return nil, errors.New("站点标识或域名无法核对")
	}

	apacheDomain, apache := input.DiagnosisApacheSites[marker.ID]
	if apache && !strings.EqualFold(apacheDomain, marker.Domain) {
		return nil, errors.New("面板登记的站点域名与执行器站点标识不一致")
	}

	budget := 30 * time.Second
	if apache {
		budget += 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	checks := make(map[string]map[string]any, len(order))
	checks["dns"] = diagnosisDNS(ctx, marker.Domain)

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	site := core.Site{ID: marker.ID, Domain: marker.Domain}
	if redirect, ok := input.DiagnosisRedirects[site.ID]; ok &&
		strings.EqualFold(redirect.Domain, site.Domain) && core.ValidID(redirect.CertificateID) {
		site.Settings.TLS = &core.SiteTLS{CertificateID: redirect.CertificateID, Redirect: true}
		site.Settings.PublicIngress = redirect.PublicIngress
	}

	health, _, healthErr := diagnosisHTTP(ctx, client, site.Domain, siteHealthPath(site), false)
	bindingVerdict, bindingDetail := "fail", "入口未返回此站点的身份校验响应。请核对域名绑定、站点状态和当前配置。"
	var bindingIdentity string
	if healthErr == nil {
		bindingIdentity = diagnosisHealthIdentity(health, site.ID)
		if bindingIdentity != "" {
			bindingVerdict, bindingDetail = "pass", "实际入口响应与该受管站点的标识一致。"
		} else if health.StatusCode == http.StatusNotFound {
			bindingVerdict, bindingDetail = "warn", "入口未返回站点校验标记。站点可能停用，或仍使用旧配置。"
		}
	}
	checks["binding"] = map[string]any{"ok": bindingVerdict == "pass", "verdict": bindingVerdict, "detail": bindingDetail}
	checks["http"] = diagnosisSiteHTTP(ctx, client, site, probePath, bindingIdentity)

	checks["nginx"] = nginxCheck()
	if apache {
		order = append(order, "apache_config", "apache_listener")
		checks["apache_config"], checks["apache_listener"] = s.diagnoseApache(ctx, marker.ID, apacheDomain)
	}
	checks["tls_certificate"] = diagnosisTLS(ctx, marker.Domain)

	scan, scanErr := inspectSiteFiles(files)
	fileVerdict, fileDetail := "pass", "已抽查站点目录和文件权限。"
	if scanErr != nil {
		fileVerdict, fileDetail = "fail", "无法读取站点文件。检查运行目录是否存在及目录权限。"
	} else if scan.Status != "safe" {
		fileVerdict, fileDetail = "warn", "文件抽查有告警或覆盖范围有限，查看具体记录。"
	}
	checks["files"] = map[string]any{"ok": fileVerdict == "pass", "verdict": fileVerdict, "detail": fileDetail, "scan": scan}
	passed := 0
	scope := "HTTP 与域名绑定由面板服务器在本机入口验证，TLS 使用该服务器解析到的域名地址。"
	if site.Settings.TLS != nil {
		scope += " 受管 HTTPS 跳转使用本机 HTTPS 入口和站点绑定证书验证。"
	}
	if _, apache := checks["apache_config"]; apache {
		scope += " Apache 检查读取磁盘上的受管配置并核对进程监听。所选路径通过 Nginx 入口请求。"
	}
	recommendations := []map[string]any{}
	for _, key := range order {
		check := checks[key]
		if check["verdict"] == "pass" {
			passed++
		} else {
			recommendations = append(recommendations, map[string]any{"check": key, "advice": check["detail"]})
		}
	}
	return map[string]any{"site_id": marker.ID, "domain": marker.Domain, "path": probePath,
		"diagnosis_symptom": input.DiagnosisSymptom, "checked_at": core.Now(), "check_order": order, "checks": checks,
		"passed_checks": passed, "total_checks": len(order), "score": passed * 100 / len(order),
		"recommendations": recommendations, "scope": scope}, nil
}

func (s *Service) moduleDiagnosisBatch(ctx context.Context, input core.AppModuleInput) (any, error) {
	if len(input.SiteIDs) < 1 || len(input.SiteIDs) > 4 {
		return nil, errors.New("请选择 1 至 4 个站点")
	}
	seen := map[string]bool{}
	for _, id := range input.SiteIDs {
		if !core.ValidID(id) || seen[id] {
			return nil, errors.New("站点标识无效或重复")
		}
		seen[id] = true
	}
	if _, err := diagnosisPath(input.Path); err != nil {
		return nil, err
	}
	if _, err := diagnosisOrder(input.DiagnosisSymptom); err != nil {
		return nil, err
	}
	type batchRow struct {
		SiteID string `json:"site_id"`
		Report any    `json:"report,omitempty"`
		Error  string `json:"error,omitempty"`
	}
	rows := make([]batchRow, len(input.SiteIDs))
	// All sites share the same active Nginx configuration and memory budget.
	nginxCheck := sync.OnceValue(func() map[string]any { return s.diagnoseNginxConfig(ctx) })
	for start := 0; start < len(rows); start += 2 {
		var workers sync.WaitGroup
		for i := start; i < min(start+2, len(rows)); i++ {
			workers.Go(func() {
				id := input.SiteIDs[i]
				report, err := s.diagnoseSite(ctx, core.AppModuleInput{SiteID: id, Path: input.Path, DiagnosisSymptom: input.DiagnosisSymptom,
					DiagnosisApacheSites: input.DiagnosisApacheSites, DiagnosisRedirects: input.DiagnosisRedirects}, nginxCheck)
				rows[i] = batchRow{SiteID: id, Report: report}
				if err != nil {
					rows[i].Error = err.Error()
				}
			})
		}
		workers.Wait()
	}
	return map[string]any{"diagnoses": rows, "checked_at": core.Now(), "site_count": len(rows)}, nil
}

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/runtimecatalog"
	"regexp"
	"strings"
	"time"
)

type PHPDynamicSpareSettings struct {
	StartServers    int `json:"start_servers"`
	MinSpareServers int `json:"min_spare_servers"`
	MaxSpareServers int `json:"max_spare_servers"`
}

type PHPSessionCookies struct {
	HTTPOnly   string `json:"http_only,omitempty"`
	Secure     string `json:"secure,omitempty"`
	SameSite   string `json:"same_site,omitempty"`
	StrictMode string `json:"strict_mode,omitempty"`
}

type PHPSettings struct {
	FPMStatus             bool                     `json:"fpm_status,omitempty"`
	Extensions            []string                 `json:"extensions,omitempty"`
	MemoryMB              int                      `json:"memory_mb"`
	MaxExecutionSeconds   int                      `json:"max_execution_seconds"`
	UploadMB              int                      `json:"upload_mb"`
	PostMB                int                      `json:"post_mb"`
	SyncNginxUploadLimit  bool                     `json:"sync_nginx_upload_limit,omitempty"`
	Timezone              string                   `json:"timezone"`
	DisplayErrors         bool                     `json:"display_errors"`
	MaxChildren           int                      `json:"max_children"`
	MaxRequests           int                      `json:"max_requests"`
	ProcessManager        string                   `json:"process_manager,omitempty"`
	BlockProcessFunctions bool                     `json:"block_process_functions,omitempty"`
	BlockURLStreams       *bool                    `json:"block_url_streams,omitempty"`
	DisabledFunctions     []string                 `json:"disabled_functions,omitempty"`
	SlowLogSeconds        int                      `json:"slow_log_seconds,omitempty"`
	RedisSessionInstance  *string                  `json:"redis_session_instance,omitempty"`
	SessionCookies        *PHPSessionCookies       `json:"session_cookies,omitempty"`
	SessionGCLifetime     int                      `json:"session_gc_lifetime_seconds,omitempty"`
	MaxInputTimeSeconds   *int                     `json:"max_input_time_seconds,omitempty"`
	MaxInputVariables     *int                     `json:"max_input_variables,omitempty"`
	MaxFileUploads        *int                     `json:"max_file_uploads,omitempty"`
	DynamicSpare          *PHPDynamicSpareSettings `json:"dynamic_spare,omitempty"`
}

func DefaultPHPSettings() PHPSettings {
	return PHPSettings{MemoryMB: 128, MaxExecutionSeconds: 60, UploadMB: 2, PostMB: 8, Timezone: "UTC", MaxChildren: 3, MaxRequests: 500}
}

var phpFunctionName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,79}$`)

const phpProcessFunctions = "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec"

var phpTimezone = regexp.MustCompile(`^[A-Za-z0-9_+\-/]{1,64}$`)

func validatePHPDisabledFunctions(functions []string) error {
	if len(functions) > 64 {
		return errors.New("每个站点最多单独禁用 64 个 PHP 函数")
	}
	seenFunctions := make(map[string]bool, len(functions))
	for _, name := range functions {
		if !phpFunctionName.MatchString(name) || seenFunctions[name] {
			return errors.New("禁用函数需填写不重复的 PHP 函数名，仅接受小写字母、数字和下划线")
		}
		switch name {
		case "array_map", "explode", "filter_var", "function_exists", "header", "in_array", "ini_get", "phpversion", "trim":
			return fmt.Errorf("函数 %s 用于核对受管 PHP 运行状态，本站设置需保留", name)
		}
		seenFunctions[name] = true
	}

	return nil
}

func ValidatePHPSettings(in *PHPSettings) error {
	if in == nil {
		return nil
	}
	if in.ProcessManager != "" && in.ProcessManager != "ondemand" && in.ProcessManager != "dynamic" {
		return errors.New("FPM 进程管理模式需为按需或动态")
	}
	seen := map[string]bool{}
	if len(in.Extensions) > 8 {
		return errors.New("每个站点最多选择 8 个独立扩展")
	}
	for _, id := range in.Extensions {
		if _, ok := runtimecatalog.FindExtension(id); !ok || seen[id] {
			return errors.New("请选择不重复且在固定目录中的 PHP 扩展")
		}
		seen[id] = true
	}
	if instance := PHPSessionRedisInstance(in); instance != "" && (!ValidID(instance) || !seen["redis-6.3.0"]) {
		return errors.New("Redis 会话存储须使用本站专用 Redis 实例并启用 Redis 扩展")
	}
	if err := validatePHPDisabledFunctions(in.DisabledFunctions); err != nil {
		return err
	}
	if in.MemoryMB < 32 || in.MemoryMB > 2048 {
		return errors.New("PHP 内存限制需为 32–2048 MiB")
	}
	if in.SlowLogSeconds < 0 || in.SlowLogSeconds > 300 {
		return errors.New("PHP 慢日志阈值需为 0–300 秒，0 表示关闭")
	}
	if in.SessionGCLifetime < 0 || in.SessionGCLifetime > 2592000 {
		return errors.New("PHP 会话文件清理阈值需为 0–2592000 秒，0 为沿用运行时设置")
	}
	if cookies := in.SessionCookies; cookies != nil {
		for _, value := range []string{cookies.HTTPOnly, cookies.Secure, cookies.StrictMode} {
			if value != "" && value != "on" && value != "off" {
				return errors.New("PHP 会话开关须选择运行时默认、开启或关闭")
			}
		}
		switch cookies.SameSite {
		case "", "Lax", "Strict":
		case "None":
			if cookies.Secure != "on" {
				return errors.New("SameSite=None 须同时开启 Secure")
			}
		default:
			return errors.New("请选择有效的 PHP 会话 SameSite 设置")
		}
	}
	if value := in.MaxInputTimeSeconds; value != nil && (*value < -1 || *value > 3600) {
		return errors.New("PHP 输入解析时间需为 -1–3600 秒")
	}
	if value := in.MaxInputVariables; value != nil && (*value < 1 || *value > 100000) {
		return errors.New("PHP 输入变量上限需为 1–100000")
	}
	if value := in.MaxFileUploads; value != nil && (*value < 1 || *value > 1024) {
		return errors.New("PHP 单次上传文件数需为 1–1024")
	}
	if in.MaxExecutionSeconds < 0 || in.MaxExecutionSeconds > 3600 {
		return errors.New("PHP 执行时间需为 0–3600 秒，0 表示不限")
	}
	if in.UploadMB < 1 || in.UploadMB > 512 || in.PostMB < in.UploadMB || in.PostMB > 512 || in.PostMB > in.MemoryMB {
		return errors.New("上传需为 1–512 MiB，POST 上限不得小于上传或超过内存限制")
	}
	if in.MaxChildren < 1 || in.MaxChildren > 32 || in.MaxRequests < 1 || in.MaxRequests > 10000 {
		return errors.New("FPM 子进程需为 1–32 个，回收请求数需为 1–10000")
	}
	if spare := in.DynamicSpare; spare != nil {
		if in.ProcessManager != "dynamic" {
			return errors.New("预启动与空闲子进程设置仅用于动态模式")
		}
		if spare.MinSpareServers < 1 || spare.StartServers < spare.MinSpareServers ||
			spare.MaxSpareServers < spare.StartServers || spare.MaxSpareServers > in.MaxChildren {
			return errors.New("请按最少空闲子进程、预启动子进程、最多空闲子进程的顺序设置，且均在最大子进程数以内")
		}
	}
	if !phpTimezone.MatchString(in.Timezone) || (in.Timezone != "UTC" && !strings.Contains(in.Timezone, "/")) {
		return errors.New("请选择有效的 IANA 时区")
	}
	if _, e := time.LoadLocation(in.Timezone); e != nil {
		return errors.New("时区不存在")
	}
	return nil
}

// Keep optional controls when an earlier client submits site parameters
// without them. An empty session policy explicitly restores its defaults.
func keepOptionalPHPSitePolicies(previous, incoming *PHPSettings) *PHPSettings {
	if incoming == nil || previous == nil {
		return incoming
	}
	result := *incoming
	if incoming.BlockURLStreams == nil && previous.BlockURLStreams != nil {
		value := *previous.BlockURLStreams
		result.BlockURLStreams = &value
	}
	if incoming.SessionCookies == nil && previous.SessionCookies != nil {
		value := *previous.SessionCookies
		result.SessionCookies = &value
	}
	if incoming.RedisSessionInstance == nil && previous.RedisSessionInstance != nil {
		value := *previous.RedisSessionInstance
		result.RedisSessionInstance = &value
	}
	return &result
}

func PHPSlowLogSeconds(settings *PHPSettings) int {
	if settings == nil {
		return 0
	}
	return settings.SlowLogSeconds
}

func PHPInstanceID(site Site) string {
	if site.PHPVersionID == "" {
		return "static"
	}
	id := site.ID + "-" + site.PHPVersionID
	if site.Settings.PHP != nil {
		b, _ := json.Marshal(site.Settings.PHP)
		id += "-cfg-" + Hash(string(b))[:24]
	}
	return id
}
func PHPIniValues(in *PHPSettings) [][2]string {
	if in == nil {
		return nil
	}
	show := "0"
	if in.DisplayErrors {
		show = "1"
	}
	values := [][2]string{{"memory_limit", fmt.Sprintf("%dM", in.MemoryMB)}, {"max_execution_time", fmt.Sprint(in.MaxExecutionSeconds)}, {"upload_max_filesize", fmt.Sprintf("%dM", in.UploadMB)}, {"post_max_size", fmt.Sprintf("%dM", in.PostMB)}, {"date.timezone", in.Timezone}, {"display_errors", show}}
	if !in.BlockProcessFunctions && len(in.DisabledFunctions) == 0 {
		return values
	}
	var disabled []string
	seen := make(map[string]bool, len(in.DisabledFunctions)+7)
	if in.BlockProcessFunctions {
		disabled = strings.Split(phpProcessFunctions, ",")
		for _, name := range disabled {
			seen[name] = true
		}
	}
	for _, name := range in.DisabledFunctions {
		if phpFunctionName.MatchString(name) && !seen[name] {
			disabled = append(disabled, name)
			seen[name] = true
		}
	}
	if len(disabled) > 0 {
		values = append(values, [2]string{"disable_functions", strings.Join(disabled, ",")})
	}
	return values
}

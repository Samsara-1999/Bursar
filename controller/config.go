package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config 为控制器配置。
// 说明：字段与 config/controller.yaml 对应，便于运维直接修改。
type Config struct {
	ListenAddr string `yaml:"listen_addr"`
	// InternalListenAddr 为内部接口监听地址（建议绑定内网 IP + 独立端口）。
	// 为空时不启用内部独立监听。
	InternalListenAddr string `yaml:"internal_listen_addr"`
	// InternalTLSCertFile / InternalTLSKeyFile 为内部监听 HTTPS 证书与私钥路径。
	InternalTLSCertFile string `yaml:"internal_tls_cert_file"`
	InternalTLSKeyFile  string `yaml:"internal_tls_key_file"`

	DatabaseDSN string `yaml:"database_dsn"`

	AgentToken            string            `yaml:"agent_token"`
	AgentLegacyTokens     []string          `yaml:"agent_legacy_tokens"`
	AgentNodeTokens       map[string]string `yaml:"agent_node_tokens"`
	AgentNodeTokenEnforce bool              `yaml:"agent_node_token_enforce"`
	AdminToken            string            `yaml:"admin_token"`
	// AuthSecret 用于签名 Web 登录会话（cookie）。建议使用强随机值。
	AuthSecret string `yaml:"auth_secret"`

	WarningThreshold float64 `yaml:"warning_threshold"`
	LimitedThreshold float64 `yaml:"limited_threshold"`

	CPUPricePerCoreMinute float64 `yaml:"cpu_price_per_core_minute"`
	SampleIntervalSeconds int     `yaml:"sample_interval_seconds"`

	EnableCPUControl       bool    `yaml:"enable_cpu_control"`
	CPULimitPercentLimited float64 `yaml:"cpu_limit_percent_limited"`
	CPULimitPercentBlocked float64 `yaml:"cpu_limit_percent_blocked"`
	OverdraftMemoryLimitGB float64 `yaml:"overdraft_memory_limit_gb"`

	KillGracePeriodSeconds int `yaml:"kill_grace_period_seconds"`

	DryRun bool `yaml:"dry_run"`

	DefaultBalance        float64 `yaml:"default_balance"`
	DefaultPricePerMinute float64 `yaml:"default_price_per_minute"`

	// Web 登录会话配置
	SessionHours int  `yaml:"session_hours"`
	CookieSecure bool `yaml:"cookie_secure"`
	// TurnstileSiteKey / TurnstileSecretKey 同时配置后启用 Cloudflare Turnstile。
	// TurnstileExpectedHostnames 用于校验 Siteverify 返回的 hostname，避免 token 被跨站复用。
	TurnstileSiteKey           string   `yaml:"turnstile_site_key"`
	TurnstileSecretKey         string   `yaml:"turnstile_secret_key"`
	TurnstileExpectedHostnames []string `yaml:"turnstile_expected_hostnames"`

	// 通行密钥（WebAuthn / Passkey）登录。
	// PasskeyAllowAllUsers=false 时只有 admin 与 power_user 能注册和使用通行密钥；true 时普通用户也可以。
	// PasskeyRPID 为空时按请求的 Origin 主机名推导（反向代理下与 Host / X-Forwarded-Host 校验一致）。
	// PasskeyRPOrigins 为空时只接受与请求主机一致的 https Origin（本机开发允许 http://localhost）。
	// PasskeyRPDisplayName 为空时使用平台名称。
	PasskeyAllowAllUsers bool     `yaml:"passkey_allow_all_users"`
	PasskeyRPID          string   `yaml:"passkey_rp_id"`
	PasskeyRPOrigins     []string `yaml:"passkey_rp_origins"`
	PasskeyRPDisplayName string   `yaml:"passkey_rp_display_name"`

	// 邮件找回密码默认配置（可在管理员页面里在线修改）
	SMTPHost  string `yaml:"smtp_host"`
	SMTPPort  int    `yaml:"smtp_port"`
	SMTPUser  string `yaml:"smtp_user"`
	SMTPPass  string `yaml:"smtp_pass"`
	FromEmail string `yaml:"from_email"`
	FromName  string `yaml:"from_name"`

	MigrationDir string `yaml:"migration_dir"`
	WebDir       string `yaml:"web_dir"`

	// 容灾配置（主备控制器）
	HAEnabled bool   `yaml:"ha_enabled"`
	HANode    string `yaml:"ha_node"`
	HARole    string `yaml:"ha_role"` // primary / standby
	HAPeerURL string `yaml:"ha_peer_url"`
	HAToken   string `yaml:"ha_token"`

	// BackupStatusFile 由系统级备份任务写入，控制器只读并在管理员页面展示。
	BackupStatusFile       string `yaml:"backup_status_file"`
	BackupVerifyStatusFile string `yaml:"backup_verify_status_file"`

	// NFS 共享工作目录（控制器本机直接管理服务端真实路径，避免计算节点 NFS root_squash 导致 mkdir/chown 失败）
	SharedNodeRoot    string `yaml:"shared_node_root"`
	SharedClusterRoot string `yaml:"shared_cluster_root"`

	// MetricsMaxReportAgeHours：/api/metrics 以 422 拒收上报时间早于该小时数的报告（含补报）。
	// 未配置时为 168（7 天）；0 表示不限制（仅在 telemetry_retention_days=0 时允许）。
	// metric_reports 只保留 telemetry_retention_days 天，更早的报告已无法按 report_id 去重，必须拒收。
	MetricsMaxReportAgeHours *int `yaml:"metrics_max_report_age_hours"`
	// TelemetryRetentionDays：node_runtime_snapshots 与 metric_reports 的保留天数，每天定时分批清理。
	// 未配置时为 30；0 表示不清理。
	TelemetryRetentionDays *int `yaml:"telemetry_retention_days"`
	// TelemetryPruneTime：每日清理时间（北京时间 HH:MM），默认 04:30。
	// 不允许落在 02:00–03:59：每日备份从 02:00 开始，03:00 有主备同步窗口。
	TelemetryPruneTime string `yaml:"telemetry_prune_time"`
	// TelemetryPruneBatchSize：每批删除的行数，默认 5000。
	TelemetryPruneBatchSize int `yaml:"telemetry_prune_batch_size"`
}

const (
	defaultMetricsMaxReportAgeHours = 7 * 24
	defaultTelemetryRetentionDays   = 30
	defaultTelemetryPruneTime       = "04:30"
	defaultTelemetryPruneBatchSize  = 5000
)

// metricsMaxReportAge 返回 /api/metrics 接受的最大上报时间差；0 表示不限制。
func (c Config) metricsMaxReportAge() time.Duration {
	hours := defaultMetricsMaxReportAgeHours
	if c.MetricsMaxReportAgeHours != nil {
		hours = *c.MetricsMaxReportAgeHours
	}
	if hours <= 0 {
		return 0
	}
	return time.Duration(hours) * time.Hour
}

// telemetryRetentionDays 返回遥测表保留天数；0 表示不清理。
func (c Config) telemetryRetentionDays() int {
	if c.TelemetryRetentionDays == nil {
		return defaultTelemetryRetentionDays
	}
	return max(*c.TelemetryRetentionDays, 0)
}

func (c Config) telemetryPruneBatchSize() int {
	if c.TelemetryPruneBatchSize <= 0 {
		return defaultTelemetryPruneBatchSize
	}
	return c.TelemetryPruneBatchSize
}

// telemetryPruneClock 解析每日清理时间（北京时间）。
func (c Config) telemetryPruneClock() (int, int, error) {
	raw := strings.TrimSpace(c.TelemetryPruneTime)
	if raw == "" {
		raw = defaultTelemetryPruneTime
	}
	t, err := time.Parse("15:04", raw)
	if err != nil {
		return 0, 0, fmt.Errorf("telemetry_prune_time 必须是 HH:MM：%q", raw)
	}
	return t.Hour(), t.Minute(), nil
}

func (c *Config) validateTelemetryRetention() error {
	if c.MetricsMaxReportAgeHours != nil && *c.MetricsMaxReportAgeHours < 0 {
		return errors.New("metrics_max_report_age_hours 不能为负数（0 表示不限制）")
	}
	if c.TelemetryRetentionDays != nil && *c.TelemetryRetentionDays < 0 {
		return errors.New("telemetry_retention_days 不能为负数（0 表示不清理）")
	}
	if days := c.telemetryRetentionDays(); days > 0 {
		maxAge := c.metricsMaxReportAge()
		if maxAge <= 0 {
			return errors.New("启用 telemetry_retention_days 时必须限制 metrics_max_report_age_hours，否则已清理的 metric_reports 无法再去重补报")
		}
		// 至少留一天余量：拒收线必须早于清理线。
		if maxAge > time.Duration(days-1)*24*time.Hour {
			return fmt.Errorf("metrics_max_report_age_hours（%d 小时）必须比 telemetry_retention_days（%d 天）至少短 1 天", int(maxAge/time.Hour), days)
		}
	}
	hour, _, err := c.telemetryPruneClock()
	if err != nil {
		return err
	}
	if hour == 2 || hour == 3 {
		return errors.New("telemetry_prune_time 不能落在 02:00–03:59（02:00 起的每日备份、03:00 主备同步窗口）")
	}
	if c.TelemetryPruneBatchSize < 0 || c.TelemetryPruneBatchSize > 100000 {
		return errors.New("telemetry_prune_batch_size 必须在 [0, 100000]（0 表示默认 5000）")
	}
	return nil
}

func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr 不能为空")
	}
	internalAddr := strings.TrimSpace(c.InternalListenAddr)
	internalCert := strings.TrimSpace(c.InternalTLSCertFile)
	internalKey := strings.TrimSpace(c.InternalTLSKeyFile)
	if internalAddr == "" && (internalCert != "" || internalKey != "") {
		return errors.New("配置 internal_tls_cert_file/internal_tls_key_file 时 internal_listen_addr 不能为空")
	}
	if internalAddr != "" {
		if internalCert == "" || internalKey == "" {
			return errors.New("启用 internal_listen_addr 时必须配置 internal_tls_cert_file 与 internal_tls_key_file")
		}
	}
	if c.DatabaseDSN == "" {
		return errors.New("database_dsn 不能为空")
	}
	if c.WarningThreshold <= 0 {
		return errors.New("warning_threshold 必须为正数")
	}
	if c.LimitedThreshold < 0 || c.LimitedThreshold >= c.WarningThreshold {
		return errors.New("limited_threshold 必须在 [0, warning_threshold) 范围内")
	}
	if c.CPUPricePerCoreMinute < 0 {
		return errors.New("cpu_price_per_core_minute 不能为负数")
	}
	if c.SampleIntervalSeconds <= 0 || c.SampleIntervalSeconds > 600 {
		return errors.New("sample_interval_seconds 必须在 (0, 600] 范围内")
	}
	if c.CPULimitPercentLimited < 1 || c.CPULimitPercentLimited > 100 {
		return errors.New("cpu_limit_percent_limited 必须在 [1, 100] 范围内")
	}
	if c.CPULimitPercentBlocked < 1 || c.CPULimitPercentBlocked > 100 {
		return errors.New("cpu_limit_percent_blocked 必须在 [1, 100] 范围内")
	}
	if c.OverdraftMemoryLimitGB < 0 {
		return errors.New("overdraft_memory_limit_gb 不能为负数（0 表示关闭）")
	}
	if c.KillGracePeriodSeconds < 0 {
		return errors.New("kill_grace_period_seconds 不能为负数")
	}
	if c.DefaultBalance < 0 {
		return errors.New("default_balance 不能为负数")
	}
	if c.DefaultPricePerMinute < 0 {
		return errors.New("default_price_per_minute 不能为负数")
	}
	if c.AgentToken == "" {
		return errors.New("agent_token 不能为空（用于保护 /api/metrics）")
	}
	for _, tok := range c.AgentLegacyTokens {
		if strings.TrimSpace(tok) == "" {
			return errors.New("agent_legacy_tokens 不能包含空值")
		}
	}
	for nodeID, tok := range c.AgentNodeTokens {
		if strings.TrimSpace(nodeID) == "" {
			return errors.New("agent_node_tokens 不能包含空 node_id")
		}
		if strings.TrimSpace(tok) == "" {
			return errors.New("agent_node_tokens 不能包含空 token")
		}
	}
	if c.AdminToken == "" {
		return errors.New("admin_token 不能为空（用于保护 /api/admin/* 与充值/单价设置）")
	}
	if c.SessionHours < 0 || c.SessionHours > 720 {
		return errors.New("session_hours 必须在 [0, 720]（0 表示禁用会话）")
	}
	// 禁止任何“隐式降级”：只要启用了 Web 登录会话，就必须显式配置 auth_secret。
	if c.SessionHours > 0 {
		if c.AuthSecret == "" {
			return errors.New("启用 Web 登录会话时 auth_secret 不能为空（建议 openssl rand -hex 32）")
		}
		if len(c.AuthSecret) < 16 {
			return errors.New("auth_secret 长度过短：建议至少 16 字符（建议 openssl rand -hex 32）")
		}
	}
	turnstileSiteKey := strings.TrimSpace(c.TurnstileSiteKey)
	turnstileSecretKey := strings.TrimSpace(c.TurnstileSecretKey)
	if (turnstileSiteKey == "") != (turnstileSecretKey == "") {
		return errors.New("turnstile_site_key 与 turnstile_secret_key 必须同时配置或同时留空")
	}
	if turnstileSiteKey != "" {
		if len(c.TurnstileExpectedHostnames) == 0 {
			return errors.New("启用 Turnstile 时 turnstile_expected_hostnames 不能为空")
		}
		seenHostnames := make(map[string]struct{}, len(c.TurnstileExpectedHostnames))
		hostnames := make([]string, 0, len(c.TurnstileExpectedHostnames))
		for _, raw := range c.TurnstileExpectedHostnames {
			hostname := strings.ToLower(strings.TrimSpace(raw))
			if hostname == "" {
				return errors.New("turnstile_expected_hostnames 不能包含空值")
			}
			if strings.ContainsAny(hostname, "/:") {
				return errors.New("turnstile_expected_hostnames 只能填写 hostname 或 IPv4，不能包含协议、端口或路径")
			}
			if _, exists := seenHostnames[hostname]; exists {
				continue
			}
			seenHostnames[hostname] = struct{}{}
			hostnames = append(hostnames, hostname)
		}
		c.TurnstileExpectedHostnames = hostnames
	}
	if err := c.validatePasskey(); err != nil {
		return err
	}
	if c.SMTPPort < 0 || c.SMTPPort > 65535 {
		return errors.New("smtp_port 必须在 [0, 65535]")
	}
	if c.HAEnabled {
		role := strings.TrimSpace(strings.ToLower(c.HARole))
		if role != "" && role != "primary" && role != "standby" {
			return errors.New("ha_role 仅支持 primary/standby")
		}
	}
	if strings.TrimSpace(c.BackupStatusFile) == "" {
		c.BackupStatusFile = "/var/lib/gpu-controller/backup-status.json"
	}
	if strings.TrimSpace(c.BackupVerifyStatusFile) == "" {
		c.BackupVerifyStatusFile = "/var/lib/gpu-controller/backup-verify-status.json"
	}
	if strings.TrimSpace(c.SharedNodeRoot) == "" {
		c.SharedNodeRoot = filepath.FromSlash("/srv/gpu-ops/nodes")
	}
	if strings.TrimSpace(c.SharedClusterRoot) == "" {
		c.SharedClusterRoot = filepath.FromSlash("/srv/gpu-ops/cluster")
	}
	if err := c.validateTelemetryRetention(); err != nil {
		return err
	}
	return nil
}

type cliArgs struct {
	configPath  string
	showVer     bool
	healthCheck bool
}

func parseArgs() cliArgs {
	var a cliArgs
	flag.StringVar(&a.configPath, "config", "", "配置文件路径（yaml）")
	flag.BoolVar(&a.showVer, "version", false, "打印版本信息并退出")
	flag.BoolVar(&a.healthCheck, "healthcheck", false, "探测本机 /readyz 并按结果退出（供容器 HEALTHCHECK 使用）")
	flag.Parse()
	return a
}

// healthCheckURL 由 listen_addr 推导出本机可访问的 /readyz 地址。
// 监听 0.0.0.0/:: 时改用回环地址，避免容器内解析失败。
func healthCheckURL(listenAddr string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://127.0.0.1:8080/readyz"
	}
	switch strings.Trim(strings.TrimSpace(host), "[]") {
	case "", "0.0.0.0", "::", "*":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/readyz"
}

func defaultConfigPath() (string, error) {
	if p := os.Getenv("CONTROLLER_CONFIG"); p != "" {
		if fileExists(p) {
			return p, nil
		}
		return "", fmt.Errorf("环境变量 CONTROLLER_CONFIG 指向的文件不存在：%s", p)
	}

	candidates := []string{
		filepath.FromSlash("../config/controller.yaml"),
		filepath.FromSlash("config/controller.yaml"),
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p, nil
		}
	}
	return "", errors.New("未找到默认配置文件：请使用 --config 或设置 CONTROLLER_CONFIG")
}

func loadConfig(path string) (Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.applyEnvOverrides(os.LookupEnv); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// applyEnvOverrides 允许用环境变量覆盖少量关键配置项。
// 目的：容器部署时无需把密钥写进 YAML 文件（YAML 仍是完整配置的来源）。
// 只覆盖显式设置且非空的变量；空字符串视为“未设置”，避免误清空 YAML 中的值。
func (c *Config) applyEnvOverrides(lookup func(string) (string, bool)) error {
	str := func(name string, dst *string) {
		if v, ok := lookup(name); ok && strings.TrimSpace(v) != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	boolean := func(name string, dst *bool) error {
		v, ok := lookup(name)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			*dst = true
		case "0", "false", "no", "off":
			*dst = false
		default:
			return fmt.Errorf("%s 必须是布尔值（true/false）：%s", name, v)
		}
		return nil
	}

	str("GPUOPS_LISTEN_ADDR", &c.ListenAddr)
	str("GPUOPS_INTERNAL_LISTEN_ADDR", &c.InternalListenAddr)
	str("GPUOPS_INTERNAL_TLS_CERT_FILE", &c.InternalTLSCertFile)
	str("GPUOPS_INTERNAL_TLS_KEY_FILE", &c.InternalTLSKeyFile)
	str("GPUOPS_DATABASE_DSN", &c.DatabaseDSN)
	str("GPUOPS_AGENT_TOKEN", &c.AgentToken)
	str("GPUOPS_ADMIN_TOKEN", &c.AdminToken)
	str("GPUOPS_AUTH_SECRET", &c.AuthSecret)
	str("GPUOPS_MIGRATION_DIR", &c.MigrationDir)
	str("GPUOPS_WEB_DIR", &c.WebDir)
	str("GPUOPS_HA_TOKEN", &c.HAToken)

	// 通行密钥：同时接受不带前缀的 PASSKEY_* 与带前缀的 GPUOPS_PASSKEY_*，两者都设置时带前缀的生效。
	for _, prefix := range []string{"PASSKEY_", "GPUOPS_PASSKEY_"} {
		str(prefix+"RP_ID", &c.PasskeyRPID)
		str(prefix+"RP_DISPLAY_NAME", &c.PasskeyRPDisplayName)
		if v, ok := lookup(prefix + "RP_ORIGINS"); ok && strings.TrimSpace(v) != "" {
			c.PasskeyRPOrigins = splitConfigList(v)
		}
		if err := boolean(prefix+"ALLOW_ALL_USERS", &c.PasskeyAllowAllUsers); err != nil {
			return err
		}
	}

	if err := boolean("GPUOPS_COOKIE_SECURE", &c.CookieSecure); err != nil {
		return err
	}
	return boolean("GPUOPS_DRY_RUN", &c.DryRun)
}

// splitConfigList 解析逗号分隔的环境变量列表，忽略空白项。
func splitConfigList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

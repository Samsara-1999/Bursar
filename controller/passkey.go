package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// 通行密钥（WebAuthn / Passkey）。
//
// 登录流程：login/begin 生成挑战（可带用户名，也可不带用户名走可发现凭证），浏览器调用
// navigator.credentials.get()，login/finish 校验断言后签发与密码登录完全相同的会话 cookie。
// 通行密钥登录本身就是抗钓鱼的强认证，因此跳过密码、TOTP 与人机验证。
//
// RP ID 与允许的 Origin 默认按请求推导：Origin 主机名必须与 Host / X-Forwarded-Host 一致，
// 且只接受 https（本机开发允许 http://localhost）。部署在反向代理后但代理不保留 Host 时，
// 显式配置 passkey_rp_id / passkey_rp_origins。

const (
	passkeyCeremonyTTL        = 5 * time.Minute
	passkeyCeremonyMaxPending = 10000
	passkeyCeremonyPruneEvery = 30 * time.Second
	passkeyMaxPerAccount      = 20
	passkeyNameMaxRunes       = 60
	passkeyDefaultName        = "通行密钥"
	passkeyFallbackRPName     = "GPU Ops Platform"
	passkeyRequestMaxBytes    = 1 << 20
	passkeyUserHandleContext  = "gpuops-passkey-user-handle:v1"
)

var (
	errPasskeyCeremonyNotFound   = errors.New("passkey_challenge_invalid")
	errPasskeyCeremonyExpired    = errors.New("passkey_challenge_expired")
	errPasskeyUnknownCredential  = errors.New("passkey_unknown_credential")
	errPasskeyUserHandleMismatch = errors.New("passkey_user_handle_mismatch")
)

// ---------- 角色准入 ----------

// passkeyRoleAllowed：admin 与 power_user 始终允许；user 仅在 passkey_allow_all_users=true 时允许。
func passkeyRoleAllowed(role string, allowAllUsers bool) bool {
	switch normalizeAuthAccountRole(role) {
	case "admin", "power_user":
		return true
	case "user":
		return allowAllUsers
	default:
		return false
	}
}

func (s *Server) isPasskeyRoleAllowed(role string) bool {
	return passkeyRoleAllowed(role, s.cfg.PasskeyAllowAllUsers)
}

func passkeyRoleNotAllowedMessage(allowAllUsers bool) string {
	if allowAllUsers {
		return "当前账号角色不支持通行密钥"
	}
	return "当前账号角色暂不支持通行密钥：仅管理员和高级用户可以使用"
}

// ---------- 配置校验 ----------

func (c *Config) validatePasskey() error {
	rpID := normalizePasskeyRPID(c.PasskeyRPID)
	if rpID != "" {
		if strings.ContainsAny(rpID, "/:@?#") {
			return errors.New("passkey_rp_id 只能填写域名（如 dash.example.org），不能包含协议、端口或路径")
		}
		if net.ParseIP(rpID) != nil {
			return errors.New("passkey_rp_id 不能是 IP 地址：WebAuthn 只接受域名（本机开发用 localhost）")
		}
		if err := protocol.ValidateRPID(rpID); err != nil {
			return fmt.Errorf("passkey_rp_id 不合法：%v", err)
		}
	}
	c.PasskeyRPID = rpID

	origins := make([]string, 0, len(c.PasskeyRPOrigins))
	seen := make(map[string]struct{}, len(c.PasskeyRPOrigins))
	for _, raw := range c.PasskeyRPOrigins {
		if strings.TrimSpace(raw) == "" {
			return errors.New("passkey_rp_origins 不能包含空值")
		}
		origin, err := normalizePasskeyOrigin(raw)
		if err != nil {
			return fmt.Errorf("passkey_rp_origins 中的 %q 不合法：%v", raw, err)
		}
		host := passkeyOriginHostname(origin)
		if !passkeyOriginSchemeAllowed(origin) {
			return fmt.Errorf("passkey_rp_origins 中的 %q 必须使用 https（仅 localhost 可用 http）", raw)
		}
		if rpID != "" && !passkeyHostMatchesRPID(host, rpID) {
			return fmt.Errorf("passkey_rp_origins 中的 %q 与 passkey_rp_id=%s 不匹配：Origin 主机名必须等于 RP ID 或是它的子域名", raw, rpID)
		}
		if _, ok := seen[origin]; ok {
			continue
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	c.PasskeyRPOrigins = origins
	c.PasskeyRPDisplayName = strings.TrimSpace(c.PasskeyRPDisplayName)
	return nil
}

// ---------- RP ID / Origin 推导 ----------

type passkeyRelyingParty struct {
	ID          string
	Origin      string
	DisplayName string
}

// origins 是本次仪式允许的 Origin：仪式始终绑定到发起请求的那个 Origin。
func (rp passkeyRelyingParty) origins() []string {
	return []string{rp.Origin}
}

type passkeyRequestError struct {
	Status  int
	Code    string
	Message string
	Detail  string
}

func (e *passkeyRequestError) Error() string { return e.Message }

func newPasskeyRequestError(status int, code string, message string) *passkeyRequestError {
	return &passkeyRequestError{Status: status, Code: code, Message: message}
}

func writePasskeyError(c *gin.Context, err error) {
	var reqErr *passkeyRequestError
	if errors.As(err, &reqErr) {
		body := gin.H{"error": reqErr.Message, "code": reqErr.Code}
		if reqErr.Detail != "" {
			body["detail"] = reqErr.Detail
		}
		c.JSON(reqErr.Status, body)
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
}

func normalizePasskeyRPID(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// normalizePasskeyOrigin 把 Origin 规范为 scheme://host[:port]（小写、去掉默认端口），与浏览器序列化方式一致。
func normalizePasskeyOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return "", errors.New("Origin 为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("Origin 无法解析")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("Origin 只能是 http 或 https")
	}
	if u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", errors.New("Origin 缺少主机名")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Origin 不能包含路径、查询或片段")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("Origin 缺少主机名")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return "", errors.New("Origin 端口不合法")
		}
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + hostPart + ":" + port, nil
	}
	return scheme + "://" + hostPart, nil
}

func passkeyOriginHostname(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// passkeyHostnameFromHostHeader 从 Host / X-Forwarded-Host 取主机名（去掉端口与 IPv6 方括号）。
func passkeyHostnameFromHostHeader(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(raw, "[]")), ".")
}

func firstForwardedValue(raw string) string {
	if i := strings.IndexByte(raw, ','); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

func isLoopbackHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func passkeyHostMatchesRPID(host string, rpID string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	rpID = normalizePasskeyRPID(rpID)
	if host == "" || rpID == "" {
		return false
	}
	return host == rpID || strings.HasSuffix(host, "."+rpID)
}

// passkeyOriginSchemeAllowed：WebAuthn 只在安全上下文可用，即 https 或本机回环地址上的 http。
func passkeyOriginSchemeAllowed(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		return isLoopbackHostname(u.Hostname())
	default:
		return false
	}
}

// passkeyRequestHostnames 返回请求方看到的服务主机名：X-Forwarded-Host 的第一个值与 Host。
func passkeyRequestHostnames(r *http.Request) []string {
	out := make([]string, 0, 2)
	if forwarded := passkeyHostnameFromHostHeader(firstForwardedValue(r.Header.Get("X-Forwarded-Host"))); forwarded != "" {
		out = append(out, forwarded)
	}
	if host := passkeyHostnameFromHostHeader(r.Host); host != "" {
		out = append(out, host)
	}
	return out
}

// passkeyDerivedRequestOrigin 在请求没有 Origin 头时，用 X-Forwarded-Proto / X-Forwarded-Host / Host 拼出服务地址。
func passkeyDerivedRequestOrigin(r *http.Request) (string, bool) {
	proto := strings.ToLower(firstForwardedValue(r.Header.Get("X-Forwarded-Proto")))
	if proto != "http" && proto != "https" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	host := firstForwardedValue(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return "", false
	}
	origin, err := normalizePasskeyOrigin(proto + "://" + host)
	if err != nil {
		return "", false
	}
	return origin, true
}

func passkeyOriginInList(origin string, list []string) bool {
	for _, item := range list {
		if item == origin {
			return true
		}
	}
	return false
}

// resolvePasskeyRelyingParty 根据配置与请求确定本次仪式的 RP ID 与 Origin。
//
//   - passkey_rp_id 为空时，RP ID 取 Origin 的主机名；
//   - passkey_rp_origins 非空时，Origin 必须在列表里；
//   - passkey_rp_origins 为空时，Origin 主机名必须与 Host 或 X-Forwarded-Host 一致（防跨站发起），
//     且必须是 https，或本机回环地址上的 http（本机开发时 localhost 与 127.0.0.1 视为同一主机）。
func resolvePasskeyRelyingParty(cfg Config, r *http.Request) (passkeyRelyingParty, error) {
	var origin string
	if raw := strings.TrimSpace(r.Header.Get("Origin")); raw != "" {
		normalized, err := normalizePasskeyOrigin(raw)
		if err != nil {
			return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_origin_invalid", "请求来源（Origin）不合法："+err.Error())
		}
		origin = normalized
	} else {
		derived, ok := passkeyDerivedRequestOrigin(r)
		if !ok {
			return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_origin_invalid", "无法确定请求来源（缺少 Origin 与 Host）")
		}
		origin = derived
	}
	originHost := passkeyOriginHostname(origin)

	rpID := normalizePasskeyRPID(cfg.PasskeyRPID)
	if rpID == "" {
		rpID = originHost
	}
	if net.ParseIP(strings.Trim(rpID, "[]")) != nil {
		return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_rp_id_invalid",
			"通行密钥需要通过域名访问：IP 地址不能作为 WebAuthn RP ID，本机开发请使用 http://localhost")
	}
	if err := protocol.ValidateRPID(rpID); err != nil {
		return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_rp_id_invalid", "通行密钥 RP ID 不合法："+err.Error())
	}
	if !passkeyHostMatchesRPID(originHost, rpID) {
		return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_origin_mismatch",
			fmt.Sprintf("当前访问域名 %s 与通行密钥 RP ID %s 不匹配", originHost, rpID))
	}

	if len(cfg.PasskeyRPOrigins) > 0 {
		if !passkeyOriginInList(origin, cfg.PasskeyRPOrigins) {
			return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusForbidden, "passkey_origin_not_allowed",
				fmt.Sprintf("请求来源 %s 不在 passkey_rp_origins 允许列表中", origin))
		}
		return passkeyRelyingParty{ID: rpID, Origin: origin}, nil
	}

	if !passkeyOriginSchemeAllowed(origin) {
		return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusBadRequest, "passkey_insecure_origin",
			"通行密钥仅支持通过 HTTPS 域名或 localhost 访问")
	}
	requestHosts := passkeyRequestHostnames(r)
	matched := false
	for _, host := range requestHosts {
		if host == originHost || (isLoopbackHostname(host) && isLoopbackHostname(originHost)) {
			matched = true
			break
		}
	}
	if !matched {
		return passkeyRelyingParty{}, newPasskeyRequestError(http.StatusForbidden, "passkey_origin_mismatch",
			fmt.Sprintf("请求来源 %s 与服务地址不一致：反向代理请保留 Host 或设置 X-Forwarded-Host，或配置 passkey_rp_origins", origin))
	}
	return passkeyRelyingParty{ID: rpID, Origin: origin}, nil
}

func (s *Server) passkeyDisplayName(ctx context.Context) string {
	if name := strings.TrimSpace(s.cfg.PasskeyRPDisplayName); name != "" {
		return name
	}
	if b := s.passkeys(); b != nil {
		if settings, err := b.GetPlatformSettings(ctx); err == nil {
			if name := strings.TrimSpace(settings.PlatformName); name != "" {
				return name
			}
		}
	}
	return passkeyFallbackRPName
}

func (s *Server) resolvePasskeyRP(c *gin.Context) (passkeyRelyingParty, error) {
	rp, err := resolvePasskeyRelyingParty(s.cfg, c.Request)
	if err != nil {
		return passkeyRelyingParty{}, err
	}
	rp.DisplayName = s.passkeyDisplayName(c.Request.Context())
	return rp, nil
}

func newPasskeyWebAuthn(rp passkeyRelyingParty) (*webauthn.WebAuthn, error) {
	name := strings.TrimSpace(rp.DisplayName)
	if name == "" {
		name = passkeyFallbackRPName
	}
	return webauthn.New(&webauthn.Config{
		RPID:          rp.ID,
		RPDisplayName: name,
		RPOrigins:     rp.origins(),
		// 不要求证明（attestation=none），兼容 Bitwarden 等软件验证器；
		// residentKey/userVerification 用 preferred，平台验证器与密码管理器会创建可发现凭证，
		// 不支持的硬件密钥也能注册。
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			UserVerification:   protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyCeremonyTTL, TimeoutUVD: passkeyCeremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyCeremonyTTL, TimeoutUVD: passkeyCeremonyTTL},
		},
		// 浏览器或密码管理器可能在 clientExtensionResults 里带回未请求的扩展输出（如 credProps）；
		// 我们不依赖任何扩展输出，忽略即可，避免误拒合法凭证。
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
}

// ---------- 仪式（挑战）存储 ----------

type passkeyCeremonyKind string

const (
	passkeyCeremonyRegister passkeyCeremonyKind = "register"
	passkeyCeremonyLogin    passkeyCeremonyKind = "login"
)

type passkeyCeremony struct {
	Kind       passkeyCeremonyKind
	Session    webauthn.SessionData
	RP         passkeyRelyingParty
	Role       string
	Username   string
	UserHandle []byte
	ExpiresAt  time.Time
}

// passkeyCeremonyStore 保存进行中的 WebAuthn 仪式。challenge_id 为 32 字节随机值，取出即删除（单次有效），
// 过期条目在写入时顺带清理；条目数达到上限时淘汰最早过期的条目，避免公开接口被刷爆内存。
type passkeyCeremonyStore struct {
	mu        sync.Mutex
	ttl       time.Duration
	max       int
	now       func() time.Time
	items     map[string]passkeyCeremony
	lastPrune time.Time
}

func newPasskeyCeremonyStore(ttl time.Duration, max int) *passkeyCeremonyStore {
	if ttl <= 0 {
		ttl = passkeyCeremonyTTL
	}
	if max <= 0 {
		max = passkeyCeremonyMaxPending
	}
	return &passkeyCeremonyStore{
		ttl:   ttl,
		max:   max,
		now:   time.Now,
		items: make(map[string]passkeyCeremony),
	}
}

func newPasskeyCeremonyID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (st *passkeyCeremonyStore) put(c passkeyCeremony) (string, time.Time, error) {
	id, err := newPasskeyCeremonyID()
	if err != nil {
		return "", time.Time{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	if len(st.items) >= st.max || now.Sub(st.lastPrune) >= passkeyCeremonyPruneEvery {
		st.pruneLocked(now)
	}
	for len(st.items) >= st.max {
		st.evictOldestLocked()
	}
	c.ExpiresAt = now.Add(st.ttl)
	st.items[id] = c
	return id, c.ExpiresAt, nil
}

// take 取出并删除仪式；不存在、类型不符或已过期都视为失效。
func (st *passkeyCeremonyStore) take(id string, kind passkeyCeremonyKind) (passkeyCeremony, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return passkeyCeremony{}, errPasskeyCeremonyNotFound
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	c, ok := st.items[id]
	if !ok {
		return passkeyCeremony{}, errPasskeyCeremonyNotFound
	}
	delete(st.items, id)
	if c.Kind != kind {
		return passkeyCeremony{}, errPasskeyCeremonyNotFound
	}
	if !st.now().Before(c.ExpiresAt) {
		return passkeyCeremony{}, errPasskeyCeremonyExpired
	}
	return c, nil
}

func (st *passkeyCeremonyStore) pruneLocked(now time.Time) {
	for id, c := range st.items {
		if !now.Before(c.ExpiresAt) {
			delete(st.items, id)
		}
	}
	st.lastPrune = now
}

func (st *passkeyCeremonyStore) evictOldestLocked() {
	var oldestID string
	var oldest time.Time
	for id, c := range st.items {
		if oldestID == "" || c.ExpiresAt.Before(oldest) {
			oldestID = id
			oldest = c.ExpiresAt
		}
	}
	if oldestID != "" {
		delete(st.items, oldestID)
	}
}

func (st *passkeyCeremonyStore) size() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.items)
}

func passkeyCeremonyError(err error) error {
	if errors.Is(err, errPasskeyCeremonyExpired) {
		return newPasskeyRequestError(http.StatusBadRequest, "passkey_challenge_expired", "通行密钥请求已过期，请重新开始")
	}
	return newPasskeyRequestError(http.StatusBadRequest, "passkey_challenge_invalid", "通行密钥请求已失效或已使用，请重新开始")
}

// ---------- 存储抽象 ----------

// passkeyBackend 是通行密钥处理器依赖的存储操作。生产环境由 *Store 实现；
// 单元测试注入内存实现，从而无需数据库也能覆盖完整的注册与登录仪式。
type passkeyBackend interface {
	ResolveSessionRolePerms(ctx context.Context, username string) (string, uint32, bool, error)
	LoginHintByUsername(ctx context.Context, username string) (string, error)
	GetPlatformSettings(ctx context.Context) (PlatformSettings, error)
	GetAccountTwoFactorState(ctx context.Context, username string, role string) (TwoFactorState, error)
	RecordSuccessfulLogin(ctx context.Context, username string, role string, now time.Time) error
	ListAccountPasskeys(ctx context.Context, role string, username string) ([]AccountPasskey, error)
	CountAccountPasskeys(ctx context.Context, role string, username string) (int, error)
	GetAccountPasskeyByCredentialID(ctx context.Context, credentialID []byte) (AccountPasskey, bool, error)
	InsertAccountPasskey(ctx context.Context, in AccountPasskey) (AccountPasskey, error)
	RenameAccountPasskey(ctx context.Context, role string, username string, id int64, name string) (AccountPasskey, bool, error)
	DeleteAccountPasskey(ctx context.Context, role string, username string, id int64) (bool, error)
	RecordAccountPasskeyLogin(ctx context.Context, id int64, signCount uint32, cloneWarning bool, backupState bool, usedAt time.Time) error
}

func (s *Server) passkeys() passkeyBackend {
	if s.passkeyStore != nil {
		return s.passkeyStore
	}
	if s.store != nil {
		return s.store
	}
	return nil
}

func (s *Server) passkeyCeremonyStore() *passkeyCeremonyStore {
	s.passkeyCeremoniesMu.Lock()
	defer s.passkeyCeremoniesMu.Unlock()
	if s.passkeyCeremonies == nil {
		s.passkeyCeremonies = newPasskeyCeremonyStore(passkeyCeremonyTTL, passkeyCeremonyMaxPending)
	}
	return s.passkeyCeremonies
}

// passkeyCountForAccount 只用于展示，失败时记录日志并按 0 处理，不影响登录与会话查询。
func (s *Server) passkeyCountForAccount(ctx context.Context, role string, username string) int {
	b := s.passkeys()
	if b == nil {
		return 0
	}
	n, err := b.CountAccountPasskeys(ctx, role, username)
	if err != nil {
		log.Printf("读取通行密钥数量失败 role=%s user=%s：%v", role, username, err)
		return 0
	}
	return n
}

// ---------- WebAuthn 用户 ----------

type passkeyWebAuthnUser struct {
	handle      []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *passkeyWebAuthnUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyWebAuthnUser) WebAuthnName() string                       { return u.name }
func (u *passkeyWebAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *passkeyWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func newPasskeyWebAuthnUser(handle []byte, username string, rows []AccountPasskey) *passkeyWebAuthnUser {
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		creds = append(creds, row.webauthnCredential())
	}
	return &passkeyWebAuthnUser{handle: handle, name: username, displayName: username, credentials: creds}
}

func (p AccountPasskey) webauthnCredential() webauthn.Credential {
	flags := protocol.FlagUserPresent
	if p.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if p.BackupState {
		flags |= protocol.FlagBackupState
	}
	transports := make([]protocol.AuthenticatorTransport, 0, len(p.Transports))
	for _, t := range p.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID:                p.CredentialID,
		PublicKey:         p.PublicKey,
		AttestationType:   p.AttestationType,
		AttestationFormat: p.AttestationFormat,
		Transport:         transports,
		Flags:             webauthn.NewCredentialFlags(flags),
		Authenticator: webauthn.Authenticator{
			AAGUID:       p.AAGUID,
			SignCount:    p.SignCount,
			CloneWarning: p.CloneWarning,
		},
	}
}

// passkeyUserHandle 为账号生成稳定的 user handle：已有凭证时复用库里的值（用户名变更后仍然一致），
// 否则用 auth_secret 对 (role, username) 做 HMAC，两个并发的首次注册也会得到同一个值。
func (s *Server) passkeyUserHandle(role string, username string, existing []AccountPasskey) ([]byte, error) {
	for _, row := range existing {
		if len(row.UserHandle) > 0 {
			return append([]byte(nil), row.UserHandle...), nil
		}
	}
	secret := strings.TrimSpace(s.cfg.AuthSecret)
	if secret == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		return b[:], nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(passkeyUserHandleContext + "\x00" + normalizeAuthAccountRole(role) + "\x00" + strings.TrimSpace(username)))
	return mac.Sum(nil), nil
}

func passkeyRowsForRP(rows []AccountPasskey, rpID string) []AccountPasskey {
	out := make([]AccountPasskey, 0, len(rows))
	for _, row := range rows {
		if row.RPID == "" || row.RPID == rpID {
			out = append(out, row)
		}
	}
	return out
}

// ---------- 请求与响应 ----------

type passkeyRegisterFinishReq struct {
	ChallengeID string          `json:"challenge_id"`
	Name        string          `json:"name"`
	Credential  json.RawMessage `json:"credential"`
}

type passkeyLoginBeginReq struct {
	Username string `json:"username"`
}

type passkeyLoginFinishReq struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

type passkeyRenameReq struct {
	Name string `json:"name"`
}

type PasskeySummary struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Transports     []string `json:"transports"`
	BackupEligible bool     `json:"backup_eligible"`
	BackupState    bool     `json:"backup_state"`
	RPID           string   `json:"rp_id"`
	CreatedAt      string   `json:"created_at"`
	LastUsedAt     string   `json:"last_used_at"`
}

func (p AccountPasskey) summary() PasskeySummary {
	transports := append([]string{}, p.Transports...)
	out := PasskeySummary{
		ID:             p.ID,
		Name:           p.Name,
		Transports:     transports,
		BackupEligible: p.BackupEligible,
		BackupState:    p.BackupState,
		RPID:           p.RPID,
		CreatedAt:      formatRFC3339InBeijing(p.CreatedAt),
	}
	if p.LastUsedAt != nil {
		out.LastUsedAt = formatRFC3339InBeijing(*p.LastUsedAt)
	}
	return out
}

// sanitizePasskeyName 把各种空白（含制表符、换行）压缩成单个空格，并去掉其它控制字符。
// 不去掉格式字符（Cf）：零宽连接符是 emoji 组合序列的一部分。
func sanitizePasskeyName(raw string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsSpace(r) {
			if lastSpace {
				continue
			}
			lastSpace = true
			b.WriteRune(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:n]))
}

// bindPasskeyJSON 限制请求体大小后解析 JSON；allowEmpty 时空请求体视为零值。
func bindPasskeyJSON(c *gin.Context, dst any, allowEmpty bool) error {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, passkeyRequestMaxBytes)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return newPasskeyRequestError(http.StatusRequestEntityTooLarge, "passkey_request_too_large", "请求体过大")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if allowEmpty {
			return nil
		}
		return newPasskeyRequestError(http.StatusBadRequest, "passkey_request_invalid", "请求参数不合法")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return newPasskeyRequestError(http.StatusBadRequest, "passkey_request_invalid", "请求参数不合法")
	}
	return nil
}

func passkeyProtocolDetail(err error) string {
	var perr *protocol.Error
	if errors.As(err, &perr) {
		detail := strings.TrimSpace(perr.Details)
		if info := strings.TrimSpace(perr.DevInfo); info != "" {
			detail = strings.TrimSpace(detail + "（" + info + "）")
		}
		return detail
	}
	return err.Error()
}

func passkeySessionIdentity(c *gin.Context) (string, string, error) {
	username, role := currentSessionIdentity(c)
	if username == "" || role == "" {
		return "", "", newPasskeyRequestError(http.StatusUnauthorized, "unauthorized", "unauthorized")
	}
	return username, role, nil
}

func (s *Server) requirePasskeyBackend() (passkeyBackend, error) {
	b := s.passkeys()
	if b == nil {
		return nil, errors.New("database unavailable")
	}
	return b, nil
}

// ---------- 会话管理接口（需要登录） ----------

func (s *Server) handleAuthPasskeysList(c *gin.Context) {
	username, role, err := passkeySessionIdentity(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	rows, err := b.ListAccountPasskeys(c.Request.Context(), role, username)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	items := make([]PasskeySummary, 0, len(rows))
	for _, row := range rows {
		items = append(items, row.summary())
	}
	c.JSON(http.StatusOK, gin.H{
		"allowed":         s.isPasskeyRoleAllowed(role),
		"allow_all_users": s.cfg.PasskeyAllowAllUsers,
		"max_items":       passkeyMaxPerAccount,
		"items":           items,
	})
}

func (s *Server) handleAuthPasskeyRegisterBegin(c *gin.Context) {
	username, role, err := passkeySessionIdentity(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if !s.isPasskeyRoleAllowed(role) {
		writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_role_not_allowed", passkeyRoleNotAllowedMessage(s.cfg.PasskeyAllowAllUsers)))
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	rp, err := s.resolvePasskeyRP(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ctx := c.Request.Context()
	existing, err := b.ListAccountPasskeys(ctx, role, username)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if len(existing) >= passkeyMaxPerAccount {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_limit_reached",
			fmt.Sprintf("每个账号最多绑定 %d 个通行密钥，请先删除不再使用的通行密钥", passkeyMaxPerAccount)))
		return
	}
	handle, err := s.passkeyUserHandle(role, username, existing)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	wa, err := newPasskeyWebAuthn(rp)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	user := newPasskeyWebAuthnUser(handle, username, existing)
	exclusions := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, cred := range user.credentials {
		exclusions = append(exclusions, cred.Descriptor())
	}
	creation, session, err := wa.BeginRegistration(user,
		webauthn.WithExclusions(exclusions),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_begin_failed", "无法开始通行密钥注册："+err.Error()))
		return
	}
	challengeID, expiresAt, err := s.passkeyCeremonyStore().put(passkeyCeremony{
		Kind:       passkeyCeremonyRegister,
		Session:    *session,
		RP:         rp,
		Role:       role,
		Username:   username,
		UserHandle: handle,
	})
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"expires_at":   formatRFC3339InBeijing(expiresAt),
		"publicKey":    creation.Response,
	})
}

func (s *Server) handleAuthPasskeyRegisterFinish(c *gin.Context) {
	username, role, err := passkeySessionIdentity(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if !s.isPasskeyRoleAllowed(role) {
		writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_role_not_allowed", passkeyRoleNotAllowedMessage(s.cfg.PasskeyAllowAllUsers)))
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	var req passkeyRegisterFinishReq
	if err := bindPasskeyJSON(c, &req, false); err != nil {
		writePasskeyError(c, err)
		return
	}
	if strings.TrimSpace(req.ChallengeID) == "" || len(bytes.TrimSpace(req.Credential)) == 0 {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_request_invalid", "challenge_id 与 credential 不能为空"))
		return
	}
	ceremony, err := s.passkeyCeremonyStore().take(req.ChallengeID, passkeyCeremonyRegister)
	if err != nil {
		writePasskeyError(c, passkeyCeremonyError(err))
		return
	}
	if ceremony.Role != role || ceremony.Username != username {
		writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_challenge_mismatch", "通行密钥注册请求与当前登录账号不一致，请重新开始"))
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		e := newPasskeyRequestError(http.StatusBadRequest, "passkey_credential_invalid", "通行密钥数据格式不正确")
		e.Detail = passkeyProtocolDetail(err)
		writePasskeyError(c, e)
		return
	}
	wa, err := newPasskeyWebAuthn(ceremony.RP)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ctx := c.Request.Context()
	existing, err := b.ListAccountPasskeys(ctx, role, username)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if len(existing) >= passkeyMaxPerAccount {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_limit_reached",
			fmt.Sprintf("每个账号最多绑定 %d 个通行密钥，请先删除不再使用的通行密钥", passkeyMaxPerAccount)))
		return
	}
	credential, err := wa.CreateCredential(newPasskeyWebAuthnUser(ceremony.UserHandle, username, existing), ceremony.Session, parsed)
	if err != nil {
		e := newPasskeyRequestError(http.StatusBadRequest, "passkey_verification_failed", "通行密钥注册校验失败，请重试")
		e.Detail = passkeyProtocolDetail(err)
		writePasskeyError(c, e)
		return
	}
	name := truncateRunes(sanitizePasskeyName(req.Name), passkeyNameMaxRunes)
	if name == "" {
		name = passkeyDefaultName
	}
	transports := make([]string, 0, len(credential.Transport))
	for _, t := range credential.Transport {
		transports = append(transports, string(t))
	}
	row, err := b.InsertAccountPasskey(ctx, AccountPasskey{
		Role:              role,
		Username:          username,
		UserHandle:        ceremony.UserHandle,
		CredentialID:      credential.ID,
		PublicKey:         credential.PublicKey,
		AttestationType:   credential.AttestationType,
		AttestationFormat: credential.AttestationFormat,
		AAGUID:            credential.Authenticator.AAGUID,
		SignCount:         credential.Authenticator.SignCount,
		CloneWarning:      credential.Authenticator.CloneWarning,
		Transports:        transports,
		BackupEligible:    credential.Flags.BackupEligible,
		BackupState:       credential.Flags.BackupState,
		RPID:              ceremony.RP.ID,
		Name:              name,
	})
	if err != nil {
		if errors.Is(err, errAccountPasskeyDuplicate) {
			writePasskeyError(c, newPasskeyRequestError(http.StatusConflict, "passkey_already_registered", "该通行密钥已经绑定过账号，无需重复添加"))
			return
		}
		writePasskeyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "item": row.summary()})
}

func parsePasskeyID(c *gin.Context) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param("id")), 10, 64)
	if err != nil || id <= 0 {
		return 0, newPasskeyRequestError(http.StatusBadRequest, "passkey_id_invalid", "id 不合法")
	}
	return id, nil
}

func (s *Server) handleAuthPasskeyRename(c *gin.Context) {
	username, role, err := passkeySessionIdentity(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	id, err := parsePasskeyID(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	var req passkeyRenameReq
	if err := bindPasskeyJSON(c, &req, false); err != nil {
		writePasskeyError(c, err)
		return
	}
	name := sanitizePasskeyName(req.Name)
	if name == "" {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_name_required", "通行密钥名称不能为空"))
		return
	}
	if utf8.RuneCountInString(name) > passkeyNameMaxRunes {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_name_too_long", fmt.Sprintf("通行密钥名称不能超过 %d 个字符", passkeyNameMaxRunes)))
		return
	}
	row, ok, err := b.RenameAccountPasskey(c.Request.Context(), role, username, id, name)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if !ok {
		writePasskeyError(c, newPasskeyRequestError(http.StatusNotFound, "passkey_not_found", "通行密钥不存在"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "item": row.summary()})
}

func (s *Server) handleAuthPasskeyDelete(c *gin.Context) {
	username, role, err := passkeySessionIdentity(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	id, err := parsePasskeyID(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ok, err := b.DeleteAccountPasskey(c.Request.Context(), role, username, id)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if !ok {
		writePasskeyError(c, newPasskeyRequestError(http.StatusNotFound, "passkey_not_found", "通行密钥不存在"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---------- 登录接口（公开） ----------

func (s *Server) handleAuthPasskeyLoginBegin(c *gin.Context) {
	if s.cfg.SessionHours == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_disabled"})
		return
	}
	var req passkeyLoginBeginReq
	if err := bindPasskeyJSON(c, &req, true); err != nil {
		writePasskeyError(c, err)
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	rp, err := s.resolvePasskeyRP(c)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	wa, err := newPasskeyWebAuthn(rp)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ctx := c.Request.Context()
	ceremony := passkeyCeremony{Kind: passkeyCeremonyLogin, RP: rp}
	var assertion *protocol.CredentialAssertion
	var session *webauthn.SessionData
	username := strings.TrimSpace(req.Username)
	if username == "" {
		// 不带用户名：可发现凭证登录，由验证器列出本站可用的通行密钥。
		assertion, session, err = wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	} else {
		notRegistered := newPasskeyRequestError(http.StatusBadRequest, "passkey_not_registered", "该账号在当前域名下没有可用的通行密钥，请使用密码登录")
		role, _, ok, resolveErr := b.ResolveSessionRolePerms(ctx, username)
		if resolveErr != nil {
			writePasskeyError(c, resolveErr)
			return
		}
		if !ok {
			writePasskeyError(c, notRegistered)
			return
		}
		if !s.isPasskeyRoleAllowed(role) {
			writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_role_not_allowed", passkeyRoleNotAllowedMessage(s.cfg.PasskeyAllowAllUsers)))
			return
		}
		rows, listErr := b.ListAccountPasskeys(ctx, role, username)
		if listErr != nil {
			writePasskeyError(c, listErr)
			return
		}
		rows = passkeyRowsForRP(rows, rp.ID)
		if len(rows) == 0 {
			writePasskeyError(c, notRegistered)
			return
		}
		handle := append([]byte(nil), rows[0].UserHandle...)
		assertion, session, err = wa.BeginLogin(newPasskeyWebAuthnUser(handle, username, rows), webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err == nil && assertion != nil {
			// 清空 allowCredentials 中的 transports 限制，避免桌面端注册的 internal 标记
			// 导致移动端密码管理器（如 Bitwarden）被跳过而只弹出二维码/本机密钥。
			for i := range assertion.Response.AllowedCredentials {
				assertion.Response.AllowedCredentials[i].Transport = nil
			}
		}
		ceremony.Role = role
		ceremony.Username = username
		ceremony.UserHandle = handle
	}
	if err != nil {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_begin_failed", "无法开始通行密钥登录："+err.Error()))
		return
	}
	ceremony.Session = *session
	challengeID, expiresAt, err := s.passkeyCeremonyStore().put(ceremony)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"expires_at":   formatRFC3339InBeijing(expiresAt),
		"publicKey":    assertion.Response,
	})
}

func (s *Server) handleAuthPasskeyLoginFinish(c *gin.Context) {
	if s.cfg.SessionHours == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_disabled"})
		return
	}
	var req passkeyLoginFinishReq
	if err := bindPasskeyJSON(c, &req, false); err != nil {
		writePasskeyError(c, err)
		return
	}
	if strings.TrimSpace(req.ChallengeID) == "" || len(bytes.TrimSpace(req.Credential)) == 0 {
		writePasskeyError(c, newPasskeyRequestError(http.StatusBadRequest, "passkey_request_invalid", "challenge_id 与 credential 不能为空"))
		return
	}
	b, err := s.requirePasskeyBackend()
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ceremony, err := s.passkeyCeremonyStore().take(req.ChallengeID, passkeyCeremonyLogin)
	if err != nil {
		writePasskeyError(c, passkeyCeremonyError(err))
		return
	}
	// 登录接口不需要 CSRF token；浏览器发起的完成请求必须与开始请求同源，挡住跨站登录伪造。
	if raw := strings.TrimSpace(c.GetHeader("Origin")); raw != "" {
		origin, originErr := normalizePasskeyOrigin(raw)
		if originErr != nil || !passkeyOriginInList(origin, ceremony.RP.origins()) {
			writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_origin_mismatch", "通行密钥登录请求来源与开始时不一致，请刷新页面后重试"))
			return
		}
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		e := newPasskeyRequestError(http.StatusBadRequest, "passkey_credential_invalid", "通行密钥数据格式不正确")
		e.Detail = passkeyProtocolDetail(err)
		writePasskeyError(c, e)
		return
	}
	wa, err := newPasskeyWebAuthn(ceremony.RP)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	ctx := c.Request.Context()

	var matched AccountPasskey
	var lookupErr error
	var credential *webauthn.Credential
	if ceremony.Username == "" {
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			row, ok, err := b.GetAccountPasskeyByCredentialID(ctx, rawID)
			if err != nil {
				lookupErr = err
				return nil, err
			}
			if !ok {
				return nil, errPasskeyUnknownCredential
			}
			if !bytes.Equal(row.UserHandle, userHandle) {
				return nil, errPasskeyUserHandleMismatch
			}
			matched = row
			return newPasskeyWebAuthnUser(row.UserHandle, row.Username, []AccountPasskey{row}), nil
		}
		credential, err = wa.ValidateDiscoverableLogin(handler, ceremony.Session, parsed)
	} else {
		rows, listErr := b.ListAccountPasskeys(ctx, ceremony.Role, ceremony.Username)
		if listErr != nil {
			writePasskeyError(c, listErr)
			return
		}
		rows = passkeyRowsForRP(rows, ceremony.RP.ID)
		credential, err = wa.ValidateLogin(newPasskeyWebAuthnUser(ceremony.UserHandle, ceremony.Username, rows), ceremony.Session, parsed)
		if err == nil {
			found := false
			for _, row := range rows {
				if bytes.Equal(row.CredentialID, credential.ID) {
					matched = row
					found = true
					break
				}
			}
			if !found {
				err = errPasskeyUnknownCredential
			}
		}
	}
	if lookupErr != nil {
		writePasskeyError(c, lookupErr)
		return
	}
	if err != nil {
		var unknown *protocol.ErrorUnknownCredential
		if errors.Is(err, errPasskeyUnknownCredential) || errors.As(err, &unknown) {
			writePasskeyError(c, newPasskeyRequestError(http.StatusUnauthorized, "passkey_unknown_credential", "该通行密钥未绑定账号或已被删除，请使用密码登录"))
			return
		}
		e := newPasskeyRequestError(http.StatusUnauthorized, "passkey_verification_failed", "通行密钥验证失败，请重试")
		e.Detail = passkeyProtocolDetail(err)
		writePasskeyError(c, e)
		return
	}

	// 凭证有效后再确认账号当前状态：账号仍存在、角色与注册时一致、角色允许使用通行密钥、未被阻断登录。
	username := matched.Username
	role, perms, ok, err := b.ResolveSessionRolePerms(ctx, username)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	if !ok || role != matched.Role {
		writePasskeyError(c, newPasskeyRequestError(http.StatusUnauthorized, "passkey_account_changed", "该通行密钥绑定的账号已不存在或角色已变更，请使用密码登录后重新添加"))
		return
	}
	if !s.isPasskeyRoleAllowed(role) {
		writePasskeyError(c, newPasskeyRequestError(http.StatusForbidden, "passkey_role_not_allowed", passkeyRoleNotAllowedMessage(s.cfg.PasskeyAllowAllUsers)))
		return
	}
	if role == "user" {
		hint, hintErr := b.LoginHintByUsername(ctx, username)
		if hintErr != nil {
			writePasskeyError(c, hintErr)
			return
		}
		if hint != "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": hint, "code": hint})
			return
		}
	}

	now := time.Now()
	cloneWarning := matched.CloneWarning || credential.Authenticator.CloneWarning
	if credential.Authenticator.CloneWarning && !matched.CloneWarning {
		log.Printf("通行密钥签名计数异常（可能被克隆）：role=%s user=%s passkey_id=%d stored=%d", role, username, matched.ID, matched.SignCount)
	}
	if err := b.RecordAccountPasskeyLogin(ctx, matched.ID, credential.Authenticator.SignCount, cloneWarning, credential.Flags.BackupState, now); err != nil {
		writePasskeyError(c, err)
		return
	}
	if err := b.RecordSuccessfulLogin(ctx, username, role, now); err != nil {
		writePasskeyError(c, err)
		return
	}
	twoFactor, err := b.GetAccountTwoFactorState(ctx, username, role)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	passkeyCount := s.passkeyCountForAccount(ctx, role, username)
	payload, err := s.issueSessionCookie(c, username, role, perms, now)
	if err != nil {
		writePasskeyError(c, err)
		return
	}
	body := s.authSessionBody(authSessionView{
		Username:         username,
		Role:             role,
		Perms:            perms,
		TwoFactorEnabled: twoFactor.Enabled,
		PasskeyCount:     passkeyCount,
		ExpUnix:          payload.ExpUnix,
		Nonce:            payload.Nonce,
	})
	body["ok"] = true
	body["login_method"] = "passkey"
	c.JSON(http.StatusOK, body)
}

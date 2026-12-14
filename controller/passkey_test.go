package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// 这些用例不依赖数据库：存储操作由 fakePasskeyBackend 提供，验证器由 virtualPasskeyAuthenticator 模拟
// （ES256 + attestation "none"，与 Bitwarden、iCloud 钥匙串等通行密钥的形态一致），
// 注册与登录仪式完整经过真实的处理器与 go-webauthn 校验。

const passkeyTestAuthSecret = "0123456789abcdef0123456789abcdef"

// ---------- 内存存储 ----------

type fakePasskeyAccount struct {
	role      string
	perms     uint32
	hint      string
	twoFactor bool
}

type fakePasskeyBackend struct {
	mu       sync.Mutex
	accounts map[string]fakePasskeyAccount
	rows     []AccountPasskey
	nextID   int64
	logins   []string
	settings PlatformSettings
}

func newFakePasskeyBackend() *fakePasskeyBackend {
	return &fakePasskeyBackend{
		accounts: make(map[string]fakePasskeyAccount),
		settings: PlatformSettings{PlatformName: "Bursar 测试平台"},
	}
}

func (f *fakePasskeyBackend) addAccount(username string, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	perms := uint32(0)
	if role == "admin" {
		perms = permViewBoard | permViewNodes | permManageNodes | permReviewRequests
	}
	f.accounts[username] = fakePasskeyAccount{role: role, perms: perms}
}

func (f *fakePasskeyBackend) setAccount(username string, acc fakePasskeyAccount) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[username] = acc
}

func copyPasskey(p AccountPasskey) AccountPasskey {
	out := p
	out.UserHandle = append([]byte(nil), p.UserHandle...)
	out.CredentialID = append([]byte(nil), p.CredentialID...)
	out.PublicKey = append([]byte(nil), p.PublicKey...)
	out.AAGUID = append([]byte(nil), p.AAGUID...)
	out.Transports = append([]string(nil), p.Transports...)
	if p.LastUsedAt != nil {
		t := *p.LastUsedAt
		out.LastUsedAt = &t
	}
	return out
}

func (f *fakePasskeyBackend) ResolveSessionRolePerms(_ context.Context, username string) (string, uint32, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	acc, ok := f.accounts[strings.TrimSpace(username)]
	if !ok {
		return "", 0, false, nil
	}
	return acc.role, acc.perms, true, nil
}

func (f *fakePasskeyBackend) LoginHintByUsername(_ context.Context, username string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accounts[strings.TrimSpace(username)].hint, nil
}

func (f *fakePasskeyBackend) GetPlatformSettings(context.Context) (PlatformSettings, error) {
	return f.settings, nil
}

func (f *fakePasskeyBackend) GetAccountTwoFactorState(_ context.Context, username string, role string) (TwoFactorState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	acc, ok := f.accounts[username]
	if !ok {
		return TwoFactorState{}, errors.New("账号不存在")
	}
	return TwoFactorState{Username: username, Role: role, Enabled: acc.twoFactor}, nil
}

func (f *fakePasskeyBackend) RecordSuccessfulLogin(_ context.Context, username string, role string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins = append(f.logins, role+":"+username)
	return nil
}

func (f *fakePasskeyBackend) ListAccountPasskeys(_ context.Context, role string, username string) ([]AccountPasskey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []AccountPasskey{}
	for _, row := range f.rows {
		if row.Role == role && row.Username == username {
			out = append(out, copyPasskey(row))
		}
	}
	return out, nil
}

func (f *fakePasskeyBackend) CountAccountPasskeys(ctx context.Context, role string, username string) (int, error) {
	rows, err := f.ListAccountPasskeys(ctx, role, username)
	return len(rows), err
}

func (f *fakePasskeyBackend) GetAccountPasskeyByCredentialID(_ context.Context, credentialID []byte) (AccountPasskey, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.rows {
		if bytes.Equal(row.CredentialID, credentialID) {
			return copyPasskey(row), true, nil
		}
	}
	return AccountPasskey{}, false, nil
}

func (f *fakePasskeyBackend) InsertAccountPasskey(_ context.Context, in AccountPasskey) (AccountPasskey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.rows {
		if bytes.Equal(row.CredentialID, in.CredentialID) {
			return AccountPasskey{}, errAccountPasskeyDuplicate
		}
	}
	f.nextID++
	row := copyPasskey(in)
	row.ID = f.nextID
	row.Transports = normalizePasskeyTransports(row.Transports)
	row.CreatedAt = time.Now()
	f.rows = append(f.rows, row)
	return copyPasskey(row), nil
}

func (f *fakePasskeyBackend) RenameAccountPasskey(_ context.Context, role string, username string, id int64, name string) (AccountPasskey, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].Role == role && f.rows[i].Username == username {
			f.rows[i].Name = name
			return copyPasskey(f.rows[i]), true, nil
		}
	}
	return AccountPasskey{}, false, nil
}

func (f *fakePasskeyBackend) DeleteAccountPasskey(_ context.Context, role string, username string, id int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].Role == role && f.rows[i].Username == username {
			f.rows = append(f.rows[:i], f.rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakePasskeyBackend) RecordAccountPasskeyLogin(_ context.Context, id int64, signCount uint32, cloneWarning bool, backupState bool, usedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id {
			if signCount > f.rows[i].SignCount {
				f.rows[i].SignCount = signCount
			}
			f.rows[i].CloneWarning = f.rows[i].CloneWarning || cloneWarning
			f.rows[i].BackupState = backupState
			t := usedAt
			f.rows[i].LastUsedAt = &t
			return nil
		}
	}
	return errors.New("passkey not found")
}

func (f *fakePasskeyBackend) row(id int64) AccountPasskey {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.rows {
		if row.ID == id {
			return copyPasskey(row)
		}
	}
	return AccountPasskey{}
}

// ---------- 软件验证器 ----------

var bitwardenAAGUID = []byte{0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40, 0xa3, 0xd8, 0x11, 0x11, 0x6f, 0x7e, 0x83, 0x49}

type virtualPasskeyAuthenticator struct {
	t              *testing.T
	key            *ecdsa.PrivateKey
	credentialID   []byte
	userHandle     []byte
	signCount      uint32
	countUp        bool
	backupEligible bool
	backupState    bool
	transports     []string
	extensions     map[string]any
}

// newVirtualPasskey 模拟同步型通行密钥（Bitwarden/iCloud）：可备份、已同步、签名计数恒为 0。
func newVirtualPasskey(t *testing.T) *virtualPasskeyAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &virtualPasskeyAuthenticator{
		t:              t,
		key:            key,
		credentialID:   id,
		backupEligible: true,
		backupState:    true,
		transports:     []string{"hybrid", "internal"},
		// Bitwarden 等客户端会带回未请求的 credProps，服务端必须容忍。
		extensions: map[string]any{"credProps": map[string]any{"rk": true}},
	}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustB64urlDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatalf("base64url decode %q: %v", s, err)
	}
	return b
}

func (a *virtualPasskeyAuthenticator) coseKey() []byte {
	raw, err := a.key.PublicKey.Bytes()
	if err != nil {
		a.t.Fatal(err)
	}
	key := webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        raw[1:33],
		YCoord:        raw[33:65],
	}
	out, err := webauthncbor.Marshal(key)
	if err != nil {
		a.t.Fatal(err)
	}
	return out
}

func (a *virtualPasskeyAuthenticator) authenticatorData(rpID string, attested bool) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01 | 0x04) // UP | UV
	if a.backupEligible {
		flags |= 0x08
	}
	if a.backupState {
		flags |= 0x10
	}
	if attested {
		flags |= 0x40
	}
	buf := append([]byte{}, rpHash[:]...)
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint32(buf, a.signCount)
	if attested {
		buf = append(buf, bitwardenAAGUID...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(a.credentialID)))
		buf = append(buf, a.credentialID...)
		buf = append(buf, a.coseKey()...)
	}
	return buf
}

func clientDataJSON(t *testing.T, typ string, challenge string, origin string) []byte {
	t.Helper()
	out, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type testCreationOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"rp"`
	User struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	ExcludeCredentials []struct {
		ID         string   `json:"id"`
		Type       string   `json:"type"`
		Transports []string `json:"transports"`
	} `json:"excludeCredentials"`
	AuthenticatorSelection struct {
		RequireResidentKey *bool  `json:"requireResidentKey"`
		ResidentKey        string `json:"residentKey"`
		UserVerification   string `json:"userVerification"`
	} `json:"authenticatorSelection"`
	Attestation      string `json:"attestation"`
	Timeout          int    `json:"timeout"`
	PubKeyCredParams []struct {
		Type string `json:"type"`
		Alg  int    `json:"alg"`
	} `json:"pubKeyCredParams"`
}

type testRequestOptions struct {
	Challenge        string `json:"challenge"`
	RPID             string `json:"rpId"`
	Timeout          int    `json:"timeout"`
	UserVerification string `json:"userVerification"`
	AllowCredentials []struct {
		ID         string   `json:"id"`
		Type       string   `json:"type"`
		Transports []string `json:"transports"`
	} `json:"allowCredentials"`
}

// register 对注册选项做出与浏览器 navigator.credentials.create() 相同形态的应答（PublicKeyCredential JSON）。
func (a *virtualPasskeyAuthenticator) register(opts testCreationOptions, origin string) json.RawMessage {
	a.t.Helper()
	a.userHandle = mustB64urlDecode(a.t, opts.User.ID)
	attObj, err := webauthncbor.Marshal(struct {
		Fmt      string         `cbor:"fmt"`
		AttStmt  map[string]any `cbor:"attStmt"`
		AuthData []byte         `cbor:"authData"`
	}{Fmt: "none", AttStmt: map[string]any{}, AuthData: a.authenticatorData(opts.RP.ID, true)})
	if err != nil {
		a.t.Fatal(err)
	}
	out, err := json.Marshal(map[string]any{
		"id":                      b64url(a.credentialID),
		"rawId":                   b64url(a.credentialID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  a.extensions,
		"response": map[string]any{
			"clientDataJSON":    b64url(clientDataJSON(a.t, "webauthn.create", opts.Challenge, origin)),
			"attestationObject": b64url(attObj),
			"transports":        a.transports,
		},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return out
}

// assert 模拟 navigator.credentials.get()；includeUserHandle=false 模拟非可发现凭证（硬件密钥）。
func (a *virtualPasskeyAuthenticator) assert(opts testRequestOptions, origin string, includeUserHandle bool) json.RawMessage {
	a.t.Helper()
	if a.countUp {
		a.signCount++
	}
	authData := a.authenticatorData(opts.RPID, false)
	cdj := clientDataJSON(a.t, "webauthn.get", opts.Challenge, origin)
	cdjHash := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdjHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	var userHandle any
	if includeUserHandle {
		userHandle = b64url(a.userHandle)
	}
	out, err := json.Marshal(map[string]any{
		"id":                      b64url(a.credentialID),
		"rawId":                   b64url(a.credentialID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response": map[string]any{
			"authenticatorData": b64url(authData),
			"clientDataJSON":    b64url(cdj),
			"signature":         b64url(sig),
			"userHandle":        userHandle,
		},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return out
}

// ---------- HTTP 辅助 ----------

const passkeyTestOrigin = "https://dash.example.org"

func newPasskeyTestServer(t *testing.T, mutate func(*Config)) (*Server, *fakePasskeyBackend) {
	t.Helper()
	cfg := Config{
		AdminToken:   "admin-token-value",
		AgentToken:   "agent-token-value",
		SessionHours: 12,
		AuthSecret:   passkeyTestAuthSecret,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.validatePasskey(); err != nil {
		t.Fatalf("passkey 配置不合法：%v", err)
	}
	s := NewServer(cfg, nil)
	fb := newFakePasskeyBackend()
	s.passkeyStore = fb
	return s, fb
}

// passkeyTestRouter 挂载与 RouterWeb 相同的通行密钥路由；需要登录的接口用测试头代替 authSession
// （authSession 依赖数据库，真实中间件与 CSRF 由数据库集成测试覆盖）。
func passkeyTestRouter(s *Server) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	auth := func(c *gin.Context) {
		user := strings.TrimSpace(c.GetHeader("X-Test-User"))
		role := strings.TrimSpace(c.GetHeader("X-Test-Role"))
		if user == "" || role == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set("auth_user", user)
		c.Set("auth_role", role)
		c.Next()
	}
	api := r.Group("/api")
	api.GET("/auth/passkeys", auth, s.handleAuthPasskeysList)
	api.POST("/auth/passkeys/register/begin", auth, s.handleAuthPasskeyRegisterBegin)
	api.POST("/auth/passkeys/register/finish", auth, s.handleAuthPasskeyRegisterFinish)
	api.PATCH("/auth/passkeys/:id", auth, s.handleAuthPasskeyRename)
	api.DELETE("/auth/passkeys/:id", auth, s.handleAuthPasskeyDelete)
	api.POST("/auth/passkeys/login/begin", s.handleAuthPasskeyLoginBegin)
	api.POST("/auth/passkeys/login/finish", s.handleAuthPasskeyLoginFinish)
	return r
}

type passkeyTestCall struct {
	method  string
	path    string
	body    any
	user    string
	role    string
	origin  string
	headers map[string]string
}

func doPasskeyCall(t *testing.T, h http.Handler, call passkeyTestCall) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch v := call.body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(v))
	case []byte:
		reader = bytes.NewReader(v)
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(call.method, call.path, reader)
	req.Host = "dash.example.org"
	req.Header.Set("Content-Type", "application/json")
	origin := call.origin
	if origin == "" {
		origin = passkeyTestOrigin
	}
	if origin != "-" {
		req.Header.Set("Origin", origin)
	}
	if call.user != "" {
		req.Header.Set("X-Test-User", call.user)
		req.Header.Set("X-Test-Role", call.role)
	}
	for k, v := range call.headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decodeJSONBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是 JSON（%d）：%s", w.Code, w.Body.String())
	}
	return out
}

type passkeyBeginResult struct {
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"publicKey"`
}

func decodeBegin(t *testing.T, w *httptest.ResponseRecorder) passkeyBeginResult {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("begin 期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	var out passkeyBeginResult
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ChallengeID == "" || len(out.PublicKey) == 0 {
		t.Fatalf("begin 响应缺少 challenge_id 或 publicKey：%s", w.Body.String())
	}
	return out
}

func registerVirtualPasskey(t *testing.T, h http.Handler, auth *virtualPasskeyAuthenticator, user string, role string, name string) map[string]any {
	t.Helper()
	begin := decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: user, role: role}))
	var opts testCreationOptions
	if err := json.Unmarshal(begin.PublicKey, &opts); err != nil {
		t.Fatal(err)
	}
	w := doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: user, role: role,
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": name, "credential": auth.register(opts, passkeyTestOrigin)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("register/finish 期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	item, _ := decodeJSONBody(t, w)["item"].(map[string]any)
	if item == nil {
		t.Fatalf("register/finish 响应缺少 item：%s", w.Body.String())
	}
	return item
}

func beginPasskeyLogin(t *testing.T, h http.Handler, username string) (passkeyBeginResult, testRequestOptions) {
	t.Helper()
	body := map[string]any{}
	if username != "" {
		body["username"] = username
	}
	begin := decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/login/begin", body: body}))
	var opts testRequestOptions
	if err := json.Unmarshal(begin.PublicKey, &opts); err != nil {
		t.Fatal(err)
	}
	return begin, opts
}

func finishPasskeyLogin(t *testing.T, h http.Handler, challengeID string, credential json.RawMessage, origin string) *httptest.ResponseRecorder {
	t.Helper()
	return doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/login/finish", origin: origin,
		body: map[string]any{"challenge_id": challengeID, "credential": credential},
	})
}

func sessionCookieFrom(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	return nil
}

func passkeyErrorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	body := decodeJSONBody(t, w)
	code, _ := body["code"].(string)
	if code == "" {
		code, _ = body["error"].(string)
	}
	return code
}

// ---------- 角色准入 ----------

func TestPasskeyRoleAllowed(t *testing.T) {
	cases := []struct {
		role     string
		allowAll bool
		want     bool
	}{
		{"admin", false, true},
		{"power_user", false, true},
		{"user", false, false},
		{"admin", true, true},
		{"power_user", true, true},
		{"user", true, true},
		{"", true, false},
		{"root", true, false},
	}
	for _, tc := range cases {
		if got := passkeyRoleAllowed(tc.role, tc.allowAll); got != tc.want {
			t.Fatalf("passkeyRoleAllowed(%q, allowAll=%v)=%v，期望 %v", tc.role, tc.allowAll, got, tc.want)
		}
	}
}

func TestAuthSessionBodyPasskeyFields(t *testing.T) {
	for _, allowAll := range []bool{false, true} {
		s := NewServer(Config{PasskeyAllowAllUsers: allowAll}, nil)
		for _, role := range []string{"admin", "power_user", "user"} {
			body := s.authSessionBody(authSessionView{Username: "alice", Role: role, PasskeyCount: 2, ExpUnix: time.Now().Unix(), Nonce: "n"})
			if body["passkey_allowed"] != passkeyRoleAllowed(role, allowAll) {
				t.Fatalf("allowAll=%v role=%s passkey_allowed=%v", allowAll, role, body["passkey_allowed"])
			}
			if body["passkey_count"] != 2 || body["passkey_allow_all_users"] != allowAll {
				t.Fatalf("passkey 字段不正确：%v", body)
			}
			if body["authenticated"] != true || body["csrf_token"] != "n" || body["username"] != "alice" || body["role"] != role {
				t.Fatalf("会话字段不正确：%v", body)
			}
		}
	}
}

// ---------- RP ID / Origin 推导 ----------

func TestResolvePasskeyRelyingParty(t *testing.T) {
	type headers map[string]string
	cases := []struct {
		name       string
		cfg        Config
		host       string
		headers    headers
		wantErr    string
		wantRPID   string
		wantOrigin string
	}{
		{
			name:       "显式 RP ID 与 Origin 列表",
			cfg:        Config{PasskeyRPID: "dash.example.org", PasskeyRPOrigins: []string{"https://dash.example.org"}},
			host:       "127.0.0.1:8080",
			headers:    headers{"Origin": "https://dash.example.org"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:    "显式 Origin 列表拒绝其它来源",
			cfg:     Config{PasskeyRPOrigins: []string{"https://dash.example.org"}},
			host:    "dash.example.org",
			headers: headers{"Origin": "https://evil.example"},
			wantErr: "passkey_origin_not_allowed",
		},
		{
			name:       "反向代理：X-Forwarded-Host 与 X-Forwarded-Proto",
			host:       "127.0.0.1:8080",
			headers:    headers{"Origin": "https://dash.example.org", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "dash.example.org"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:       "反向代理：多级 X-Forwarded-Host 取第一个",
			host:       "10.0.0.5:8080",
			headers:    headers{"Origin": "https://dash.example.org", "X-Forwarded-Host": "dash.example.org, internal-lb:8080"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:       "反向代理保留 Host（文档推荐的 nginx 配置）",
			host:       "dash.example.org",
			headers:    headers{"Origin": "https://dash.example.org", "X-Forwarded-Proto": "https"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:       "Origin 带默认端口时规范化",
			host:       "dash.example.org",
			headers:    headers{"Origin": "https://Dash.Example.org:443"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:       "非默认端口保留在 Origin 中",
			host:       "dash.example.org:8443",
			headers:    headers{"Origin": "https://dash.example.org:8443"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org:8443",
		},
		{
			name:       "缺少 Origin 时按代理头推导",
			host:       "127.0.0.1:8080",
			headers:    headers{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "dash.example.org"},
			wantRPID:   "dash.example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:    "跨站 Origin 与服务主机不一致",
			host:    "dash.example.org",
			headers: headers{"Origin": "https://evil.example"},
			wantErr: "passkey_origin_mismatch",
		},
		{
			name:    "代理未保留 Host 且未配置 Origin 列表",
			host:    "127.0.0.1:8080",
			headers: headers{"Origin": "https://dash.example.org"},
			wantErr: "passkey_origin_mismatch",
		},
		{
			name:    "公网域名不能用 http",
			host:    "dash.example.org",
			headers: headers{"Origin": "http://dash.example.org"},
			wantErr: "passkey_insecure_origin",
		},
		{
			name:       "本机开发：Vite 代理把 Host 改成 127.0.0.1",
			host:       "127.0.0.1:8080",
			headers:    headers{"Origin": "http://localhost:5173"},
			wantRPID:   "localhost",
			wantOrigin: "http://localhost:5173",
		},
		{
			name:       "本机直连 localhost",
			host:       "localhost:8080",
			headers:    headers{"Origin": "http://localhost:8080"},
			wantRPID:   "localhost",
			wantOrigin: "http://localhost:8080",
		},
		{
			name:    "IP 地址不能作为 RP ID",
			host:    "127.0.0.1:8080",
			headers: headers{"Origin": "http://127.0.0.1:8080"},
			wantErr: "passkey_rp_id_invalid",
		},
		{
			name:       "显式父域名 RP ID",
			cfg:        Config{PasskeyRPID: "example.org"},
			host:       "dash.example.org",
			headers:    headers{"Origin": "https://dash.example.org"},
			wantRPID:   "example.org",
			wantOrigin: "https://dash.example.org",
		},
		{
			name:    "显式 RP ID 与访问域名不匹配",
			cfg:     Config{PasskeyRPID: "other.example"},
			host:    "dash.example.org",
			headers: headers{"Origin": "https://dash.example.org"},
			wantErr: "passkey_origin_mismatch",
		},
		{
			name:    "Origin 为 null",
			host:    "dash.example.org",
			headers: headers{"Origin": "null"},
			wantErr: "passkey_origin_invalid",
		},
		{
			name:    "Origin 带路径",
			host:    "dash.example.org",
			headers: headers{"Origin": "https://dash.example.org/login"},
			wantErr: "passkey_origin_invalid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if err := cfg.validatePasskey(); err != nil {
				t.Fatalf("配置校验失败：%v", err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/login/begin", nil)
			req.Host = tc.host
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rp, err := resolvePasskeyRelyingParty(cfg, req)
			if tc.wantErr != "" {
				var reqErr *passkeyRequestError
				if !errors.As(err, &reqErr) || reqErr.Code != tc.wantErr {
					t.Fatalf("期望错误 %s，实际 rp=%+v err=%v", tc.wantErr, rp, err)
				}
				if strings.TrimSpace(reqErr.Message) == "" {
					t.Fatal("错误信息不能为空")
				}
				return
			}
			if err != nil {
				t.Fatalf("意外错误：%v", err)
			}
			if rp.ID != tc.wantRPID || rp.Origin != tc.wantOrigin {
				t.Fatalf("rp=%+v，期望 id=%s origin=%s", rp, tc.wantRPID, tc.wantOrigin)
			}
		})
	}
}

func TestConfigValidatePasskey(t *testing.T) {
	cfg := Config{
		PasskeyRPID:          " Dash.Example.org. ",
		PasskeyRPOrigins:     []string{"https://DASH.example.org:443/", "https://dash.example.org", "https://sso.dash.example.org"},
		PasskeyRPDisplayName: "  GPU 平台  ",
	}
	if err := cfg.validatePasskey(); err != nil {
		t.Fatalf("合法配置被拒绝：%v", err)
	}
	if cfg.PasskeyRPID != "dash.example.org" {
		t.Fatalf("RP ID 未规范化：%q", cfg.PasskeyRPID)
	}
	if strings.Join(cfg.PasskeyRPOrigins, ",") != "https://dash.example.org,https://sso.dash.example.org" {
		t.Fatalf("Origin 未规范化去重：%v", cfg.PasskeyRPOrigins)
	}
	if cfg.PasskeyRPDisplayName != "GPU 平台" {
		t.Fatalf("显示名未去空白：%q", cfg.PasskeyRPDisplayName)
	}

	local := Config{PasskeyRPOrigins: []string{"http://localhost:5173"}}
	if err := local.validatePasskey(); err != nil {
		t.Fatalf("localhost 开发 Origin 应允许 http：%v", err)
	}

	bad := []Config{
		{PasskeyRPID: "https://dash.example.org"},
		{PasskeyRPID: "dash.example.org:443"},
		{PasskeyRPID: "192.0.2.10"},
		{PasskeyRPOrigins: []string{"http://dash.example.org"}},
		{PasskeyRPOrigins: []string{"https://dash.example.org/app"}},
		{PasskeyRPOrigins: []string{"ftp://dash.example.org"}},
		{PasskeyRPOrigins: []string{" "}},
		{PasskeyRPID: "dash.example.org", PasskeyRPOrigins: []string{"https://evil.example"}},
	}
	for i, c := range bad {
		if err := c.validatePasskey(); err == nil {
			t.Fatalf("用例 %d 应被拒绝：%+v", i, c)
		}
	}
}

func TestConfigEnvPasskeyOverrides(t *testing.T) {
	env := map[string]string{
		"PASSKEY_ALLOW_ALL_USERS": "true",
		"PASSKEY_RP_ID":           "dash.example.org",
		"PASSKEY_RP_ORIGINS":      "https://dash.example.org, https://sso.example.org ,",
		"PASSKEY_RP_DISPLAY_NAME": "Bursar GPU",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	var cfg Config
	if err := cfg.applyEnvOverrides(lookup); err != nil {
		t.Fatal(err)
	}
	if !cfg.PasskeyAllowAllUsers || cfg.PasskeyRPID != "dash.example.org" || cfg.PasskeyRPDisplayName != "Bursar GPU" {
		t.Fatalf("PASSKEY_* 未生效：%+v", cfg)
	}
	if strings.Join(cfg.PasskeyRPOrigins, "|") != "https://dash.example.org|https://sso.example.org" {
		t.Fatalf("PASSKEY_RP_ORIGINS 解析错误：%v", cfg.PasskeyRPOrigins)
	}

	// 带 GPUOPS_ 前缀的变量与其它配置一致，并且优先于不带前缀的写法。
	env["GPUOPS_PASSKEY_ALLOW_ALL_USERS"] = "false"
	env["GPUOPS_PASSKEY_RP_ID"] = "example.org"
	cfg = Config{}
	if err := cfg.applyEnvOverrides(lookup); err != nil {
		t.Fatal(err)
	}
	if cfg.PasskeyAllowAllUsers || cfg.PasskeyRPID != "example.org" {
		t.Fatalf("GPUOPS_PASSKEY_* 应覆盖 PASSKEY_*：%+v", cfg)
	}

	env = map[string]string{"PASSKEY_ALLOW_ALL_USERS": "maybe"}
	cfg = Config{}
	if err := cfg.applyEnvOverrides(lookup); err == nil {
		t.Fatal("非法布尔值应报错")
	}

	// 默认关闭：普通用户不能使用通行密钥。
	if (Config{}).PasskeyAllowAllUsers {
		t.Fatal("passkey_allow_all_users 默认应为 false")
	}
}

// ---------- 仪式存储 ----------

func TestPasskeyCeremonyStoreSingleUseAndExpiry(t *testing.T) {
	st := newPasskeyCeremonyStore(5*time.Minute, 100)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	id, expiresAt, err := st.put(passkeyCeremony{Kind: passkeyCeremonyLogin, Username: "root"})
	if err != nil {
		t.Fatal(err)
	}
	if len(mustB64urlDecode(t, id)) != 32 {
		t.Fatalf("challenge_id 应为 32 字节随机值：%q", id)
	}
	if !expiresAt.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("过期时间不正确：%v", expiresAt)
	}
	got, err := st.take(id, passkeyCeremonyLogin)
	if err != nil || got.Username != "root" {
		t.Fatalf("首次取出失败：%+v %v", got, err)
	}
	if _, err := st.take(id, passkeyCeremonyLogin); !errors.Is(err, errPasskeyCeremonyNotFound) {
		t.Fatalf("同一挑战第二次使用应失败，实际 %v", err)
	}

	// 类型不符也会消耗掉挑战，不能换个接口重放。
	id, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyRegister})
	if _, err := st.take(id, passkeyCeremonyLogin); !errors.Is(err, errPasskeyCeremonyNotFound) {
		t.Fatalf("类型不符应失败，实际 %v", err)
	}
	if _, err := st.take(id, passkeyCeremonyRegister); !errors.Is(err, errPasskeyCeremonyNotFound) {
		t.Fatalf("类型不符后挑战应已失效，实际 %v", err)
	}

	// 过期。
	id, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	now = now.Add(5*time.Minute + time.Second)
	if _, err := st.take(id, passkeyCeremonyLogin); !errors.Is(err, errPasskeyCeremonyExpired) {
		t.Fatalf("过期挑战应返回 expired，实际 %v", err)
	}
	if _, err := st.take(id, passkeyCeremonyLogin); !errors.Is(err, errPasskeyCeremonyNotFound) {
		t.Fatalf("过期挑战取出后应删除，实际 %v", err)
	}
	if _, err := st.take("", passkeyCeremonyLogin); !errors.Is(err, errPasskeyCeremonyNotFound) {
		t.Fatalf("空 challenge_id 应失败，实际 %v", err)
	}
}

func TestPasskeyCeremonyStorePrunesAndCapsPending(t *testing.T) {
	st := newPasskeyCeremonyStore(time.Minute, 3)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	first, _, _ := st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	now = now.Add(time.Second)
	second, _, _ := st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	now = now.Add(time.Second)
	_, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	now = now.Add(time.Second)
	_, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	if st.size() != 3 {
		t.Fatalf("达到上限后应淘汰最早的挑战，实际 %d 条", st.size())
	}
	if _, err := st.take(first, passkeyCeremonyLogin); err == nil {
		t.Fatal("最早的挑战应已被淘汰")
	}
	if _, err := st.take(second, passkeyCeremonyLogin); err != nil {
		t.Fatalf("较新的挑战应保留：%v", err)
	}

	// 过期条目在写入时清理。
	now = now.Add(2 * time.Minute)
	_, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
	if st.size() != 1 {
		t.Fatalf("过期挑战应被清理，实际 %d 条", st.size())
	}
}

func TestPasskeyCeremonyStoreConcurrentSingleUse(t *testing.T) {
	st := newPasskeyCeremonyStore(time.Minute, 1000)
	ids := make([]string, 200)
	for i := range ids {
		id, _, err := st.put(passkeyCeremony{Kind: passkeyCeremonyLogin})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	// 每个挑战被 4 个并发请求争抢，只能有一个成功。
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := make(map[string]int)
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, id := range ids {
				if _, err := st.take(id, passkeyCeremonyLogin); err == nil {
					mu.Lock()
					wins[id]++
					mu.Unlock()
				}
				_, _, _ = st.put(passkeyCeremony{Kind: passkeyCeremonyRegister})
			}
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if wins[id] != 1 {
			t.Fatalf("挑战 %s 被成功使用 %d 次", id, wins[id])
		}
	}
}

// ---------- 完整仪式 ----------

func TestPasskeyRegisterAndLoginCeremony(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	h := passkeyTestRouter(s)
	auth := newVirtualPasskey(t)

	begin := decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "root", role: "admin"}))
	var opts testCreationOptions
	if err := json.Unmarshal(begin.PublicKey, &opts); err != nil {
		t.Fatal(err)
	}
	if opts.RP.ID != "dash.example.org" || opts.RP.Name != "Bursar 测试平台" {
		t.Fatalf("rp 不正确：%+v", opts.RP)
	}
	if opts.User.Name != "root" || len(mustB64urlDecode(t, opts.User.ID)) != 32 {
		t.Fatalf("user 不正确：%+v", opts.User)
	}
	if opts.AuthenticatorSelection.ResidentKey != "preferred" || opts.AuthenticatorSelection.UserVerification != "preferred" {
		t.Fatalf("authenticatorSelection 不正确：%+v", opts.AuthenticatorSelection)
	}
	if opts.Attestation != "none" || opts.Timeout != int(passkeyCeremonyTTL/time.Millisecond) || len(opts.PubKeyCredParams) == 0 || opts.PubKeyCredParams[0].Alg != -7 {
		t.Fatalf("创建选项不正确：%s", begin.PublicKey)
	}
	if len(opts.ExcludeCredentials) != 0 {
		t.Fatalf("首次注册不应有 excludeCredentials：%+v", opts.ExcludeCredentials)
	}

	w := doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "root", role: "admin",
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "  Bitwarden\t保险库 ", "credential": auth.register(opts, passkeyTestOrigin)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("register/finish 期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	item, _ := decodeJSONBody(t, w)["item"].(map[string]any)
	if item["name"] != "Bitwarden 保险库" || item["backup_eligible"] != true || item["backup_state"] != true || item["rp_id"] != "dash.example.org" {
		t.Fatalf("item 不正确：%v", item)
	}
	if transports, _ := item["transports"].([]any); len(transports) != 2 || transports[0] != "hybrid" {
		t.Fatalf("transports 不正确：%v", item["transports"])
	}
	if item["created_at"] == "" || item["last_used_at"] != "" {
		t.Fatalf("时间字段不正确：%v", item)
	}
	id := int64(item["id"].(float64))
	stored := fb.row(id)
	if !bytes.Equal(stored.CredentialID, auth.credentialID) || !bytes.Equal(stored.UserHandle, auth.userHandle) || !bytes.Equal(stored.AAGUID, bitwardenAAGUID) || stored.AttestationFormat != "none" {
		t.Fatalf("存储的凭证不正确：%+v", stored)
	}

	// 同一挑战不能再次完成注册。
	w = doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "root", role: "admin",
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "x", "credential": auth.register(opts, passkeyTestOrigin)},
	})
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_challenge_invalid" {
		t.Fatalf("重放注册应失败，实际 %d：%s", w.Code, w.Body.String())
	}

	// 再次开始注册：已绑定的凭证出现在 excludeCredentials，user handle 保持不变。
	begin = decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "root", role: "admin"}))
	var opts2 testCreationOptions
	if err := json.Unmarshal(begin.PublicKey, &opts2); err != nil {
		t.Fatal(err)
	}
	if len(opts2.ExcludeCredentials) != 1 || opts2.ExcludeCredentials[0].ID != b64url(auth.credentialID) || opts2.User.ID != opts.User.ID {
		t.Fatalf("第二次注册选项不正确：%s", begin.PublicKey)
	}

	// 可发现凭证登录（不带用户名）。
	loginBegin, reqOpts := beginPasskeyLogin(t, h, "")
	if reqOpts.RPID != "dash.example.org" || reqOpts.UserVerification != "preferred" || len(reqOpts.AllowCredentials) != 0 {
		t.Fatalf("可发现登录选项不正确：%s", loginBegin.PublicKey)
	}
	w = finishPasskeyLogin(t, h, loginBegin.ChallengeID, auth.assert(reqOpts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusOK {
		t.Fatalf("login/finish 期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	body := decodeJSONBody(t, w)
	for k, want := range map[string]any{
		"ok": true, "authenticated": true, "username": "root", "role": "admin", "login_method": "passkey",
		"two_factor_enabled": false, "passkey_allowed": true, "passkey_count": float64(1), "passkey_allow_all_users": false,
		"can_view_board": true, "can_manage_platform_users": false,
	} {
		if body[k] != want {
			t.Fatalf("登录响应字段 %s=%v，期望 %v：%v", k, body[k], want, body)
		}
	}
	cookie := sessionCookieFrom(t, w)
	if cookie == nil || !cookie.HttpOnly || cookie.Path != "/" || cookie.MaxAge != 12*3600 || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("会话 cookie 不正确：%+v", cookie)
	}
	payload, err := verifySession(passkeyTestAuthSecret, cookie.Value, time.Now())
	if err != nil || payload.Username != "root" || payload.Role != "admin" || payload.Nonce != body["csrf_token"] {
		t.Fatalf("会话内容不正确：%+v %v", payload, err)
	}
	if body["expires_at"] != formatRFC3339InBeijing(time.Unix(payload.ExpUnix, 0)) {
		t.Fatalf("expires_at 不正确：%v", body["expires_at"])
	}
	if got := fb.row(id); got.LastUsedAt == nil || !got.BackupState {
		t.Fatalf("登录后应记录最近使用时间：%+v", got)
	}
	if len(fb.logins) != 1 || fb.logins[0] != "admin:root" {
		t.Fatalf("应记录一次成功登录：%v", fb.logins)
	}

	// 同一登录挑战不能重放。
	w = finishPasskeyLogin(t, h, loginBegin.ChallengeID, auth.assert(reqOpts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_challenge_invalid" {
		t.Fatalf("重放登录应失败，实际 %d：%s", w.Code, w.Body.String())
	}

	// 带用户名登录：allowCredentials 列出账号凭证；断言不带 userHandle（非可发现凭证）也能通过。
	loginBegin, reqOpts = beginPasskeyLogin(t, h, "root")
	if len(reqOpts.AllowCredentials) != 1 || reqOpts.AllowCredentials[0].ID != b64url(auth.credentialID) {
		t.Fatalf("allowCredentials 不正确：%s", loginBegin.PublicKey)
	}
	w = finishPasskeyLogin(t, h, loginBegin.ChallengeID, auth.assert(reqOpts, passkeyTestOrigin, false), "")
	if w.Code != http.StatusOK || sessionCookieFrom(t, w) == nil {
		t.Fatalf("带用户名登录期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyLoginUpdatesSignCountAndFlagsClone(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("ops", "power_user")
	h := passkeyTestRouter(s)
	key := newVirtualPasskey(t)
	key.countUp = true // 硬件密钥：每次签名计数递增
	key.backupEligible, key.backupState = false, false
	item := registerVirtualPasskey(t, h, key, "ops", "power_user", "YubiKey")
	id := int64(item["id"].(float64))

	for i := 0; i < 2; i++ {
		begin, opts := beginPasskeyLogin(t, h, "ops")
		if w := finishPasskeyLogin(t, h, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, false), ""); w.Code != http.StatusOK {
			t.Fatalf("第 %d 次登录失败：%d %s", i+1, w.Code, w.Body.String())
		}
	}
	if got := fb.row(id); got.SignCount != 2 || got.CloneWarning {
		t.Fatalf("签名计数应更新为 2：%+v", got)
	}

	// 计数回退：记录克隆告警，但不阻断登录（同步型通行密钥计数恒为 0 不受影响）。
	key.countUp = false
	key.signCount = 1
	begin, opts := beginPasskeyLogin(t, h, "ops")
	if w := finishPasskeyLogin(t, h, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, false), ""); w.Code != http.StatusOK {
		t.Fatalf("计数回退时登录失败：%d %s", w.Code, w.Body.String())
	}
	if got := fb.row(id); got.SignCount != 2 || !got.CloneWarning {
		t.Fatalf("计数回退应标记 clone_warning 且不降低计数：%+v", got)
	}
}

func TestPasskeyLoginRejectsWrongOriginAndUnknownCredential(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	h := passkeyTestRouter(s)
	key := newVirtualPasskey(t)
	registerVirtualPasskey(t, h, key, "root", "admin", "Bitwarden")

	// 完成请求来自其它站点：拒绝（登录接口不走 CSRF，靠同源 Origin 防止跨站登录伪造）。
	begin, opts := beginPasskeyLogin(t, h, "")
	w := finishPasskeyLogin(t, h, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, true), "https://evil.example")
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_origin_mismatch" {
		t.Fatalf("跨站完成请求应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}

	// clientDataJSON 里的 origin 不符（钓鱼站点转发的断言）：校验失败。
	begin, opts = beginPasskeyLogin(t, h, "")
	w = finishPasskeyLogin(t, h, begin.ChallengeID, key.assert(opts, "https://dash.example.org.evil.example", true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_verification_failed" {
		t.Fatalf("origin 不符的断言应被拒绝，实际 %d：%s", w.Code, w.Body.String())
	}

	// RP ID 哈希不符。
	begin, opts = beginPasskeyLogin(t, h, "")
	opts.RPID = "evil.example"
	w = finishPasskeyLogin(t, h, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_verification_failed" {
		t.Fatalf("RP ID 不符的断言应被拒绝，实际 %d：%s", w.Code, w.Body.String())
	}

	// 未注册的凭证。
	stranger := newVirtualPasskey(t)
	stranger.userHandle = []byte("someone-else-handle")
	begin, opts = beginPasskeyLogin(t, h, "")
	w = finishPasskeyLogin(t, h, begin.ChallengeID, stranger.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_unknown_credential" {
		t.Fatalf("未注册凭证应返回 401，实际 %d：%s", w.Code, w.Body.String())
	}

	// 凭证 ID 正确但 user handle 被篡改。
	forged := *key
	forged.userHandle = []byte("forged-user-handle")
	begin, opts = beginPasskeyLogin(t, h, "")
	w = finishPasskeyLogin(t, h, begin.ChallengeID, forged.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("user handle 不符应被拒绝，实际 %d：%s", w.Code, w.Body.String())
	}
	if sessionCookieFrom(t, w) != nil {
		t.Fatal("失败的登录不能签发会话")
	}
}

func TestPasskeyRoleGating(t *testing.T) {
	// 默认 passkey_allow_all_users=false：普通用户不能注册。
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("alice", "user")
	fb.addAccount("root", "admin")
	fb.addAccount("ops", "power_user")
	h := passkeyTestRouter(s)

	w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "alice", role: "user"})
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_role_not_allowed" {
		t.Fatalf("普通用户注册应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}
	if msg, _ := decodeJSONBody(t, w)["error"].(string); !strings.Contains(msg, "管理员和高级用户") {
		t.Fatalf("403 应给出中文说明：%q", msg)
	}
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/finish", body: map[string]any{"challenge_id": "x", "credential": map[string]any{}}, user: "alice", role: "user"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("普通用户完成注册应返回 403，实际 %d", w.Code)
	}
	for _, acc := range [][2]string{{"root", "admin"}, {"ops", "power_user"}} {
		w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: acc[0], role: acc[1]})
		if w.Code != http.StatusOK {
			t.Fatalf("%s 注册应允许，实际 %d：%s", acc[1], w.Code, w.Body.String())
		}
	}
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodGet, path: "/api/auth/passkeys", user: "alice", role: "user"})
	if body := decodeJSONBody(t, w); w.Code != http.StatusOK || body["allowed"] != false || body["allow_all_users"] != false {
		t.Fatalf("列表应返回 allowed=false：%d %v", w.Code, body)
	}
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/login/begin", body: map[string]any{"username": "alice"}})
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_role_not_allowed" {
		t.Fatalf("普通用户按用户名登录应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}

	// 打开 passkey_allow_all_users：同一套存储与逻辑直接对普通用户生效。
	sAll, fbAll := newPasskeyTestServer(t, func(c *Config) { c.PasskeyAllowAllUsers = true })
	fbAll.addAccount("alice", "user")
	hAll := passkeyTestRouter(sAll)
	key := newVirtualPasskey(t)
	registerVirtualPasskey(t, hAll, key, "alice", "user", "iCloud 钥匙串")
	begin, opts := beginPasskeyLogin(t, hAll, "")
	w = finishPasskeyLogin(t, hAll, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusOK {
		t.Fatalf("允许所有用户时普通用户应能登录，实际 %d：%s", w.Code, w.Body.String())
	}
	if body := decodeJSONBody(t, w); body["role"] != "user" || body["passkey_allowed"] != true || body["passkey_allow_all_users"] != true {
		t.Fatalf("普通用户登录响应不正确：%v", body)
	}

	// 已注册的普通用户凭证在关闭开关后不能再登录。
	sAll.cfg.PasskeyAllowAllUsers = false
	begin, opts = beginPasskeyLogin(t, hAll, "")
	w = finishPasskeyLogin(t, hAll, begin.ChallengeID, key.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_role_not_allowed" || sessionCookieFrom(t, w) != nil {
		t.Fatalf("关闭开关后普通用户登录应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyLoginChecksAccountState(t *testing.T) {
	s, fb := newPasskeyTestServer(t, func(c *Config) { c.PasskeyAllowAllUsers = true })
	fb.addAccount("alice", "user")
	fb.addAccount("ops", "power_user")
	h := passkeyTestRouter(s)
	aliceKey := newVirtualPasskey(t)
	registerVirtualPasskey(t, h, aliceKey, "alice", "user", "Bitwarden")
	opsKey := newVirtualPasskey(t)
	registerVirtualPasskey(t, h, opsKey, "ops", "power_user", "Windows Hello")

	// 黑名单 / 待审核等登录阻断原因与密码登录一致。
	fb.setAccount("alice", fakePasskeyAccount{role: "user", hint: "blacklisted_account"})
	begin, opts := beginPasskeyLogin(t, h, "")
	w := finishPasskeyLogin(t, h, begin.ChallengeID, aliceKey.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || decodeJSONBody(t, w)["error"] != "blacklisted_account" || sessionCookieFrom(t, w) != nil {
		t.Fatalf("黑名单账号应被拒绝，实际 %d：%s", w.Code, w.Body.String())
	}

	// 高级用户已被降级：以 power_user 身份注册的凭证不能登录成普通用户。
	fb.setAccount("ops", fakePasskeyAccount{role: "user"})
	begin, opts = beginPasskeyLogin(t, h, "")
	w = finishPasskeyLogin(t, h, begin.ChallengeID, opsKey.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_account_changed" {
		t.Fatalf("角色变更后应拒绝，实际 %d：%s", w.Code, w.Body.String())
	}

	// 账号已删除。
	fb.mu.Lock()
	delete(fb.accounts, "ops")
	fb.mu.Unlock()
	begin, opts = beginPasskeyLogin(t, h, "")
	w = finishPasskeyLogin(t, h, begin.ChallengeID, opsKey.assert(opts, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_account_changed" {
		t.Fatalf("账号删除后应拒绝，实际 %d：%s", w.Code, w.Body.String())
	}

	// 按用户名登录：不存在的账号与没有凭证的账号返回同样的提示。
	for _, name := range []string{"nobody", "ghost"} {
		if name == "ghost" {
			fb.addAccount("ghost", "admin")
		}
		w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/login/begin", body: map[string]any{"username": name}})
		if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_not_registered" {
			t.Fatalf("%s：期望 passkey_not_registered，实际 %d：%s", name, w.Code, w.Body.String())
		}
	}
}

func TestPasskeyRegisterFinishRejectsOtherAccountsChallenge(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	fb.addAccount("ops", "power_user")
	h := passkeyTestRouter(s)
	key := newVirtualPasskey(t)

	begin := decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "root", role: "admin"}))
	var opts testCreationOptions
	_ = json.Unmarshal(begin.PublicKey, &opts)
	w := doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "ops", role: "power_user",
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "x", "credential": key.register(opts, passkeyTestOrigin)},
	})
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_challenge_mismatch" {
		t.Fatalf("用他人的挑战完成注册应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}

	// 注册应答的 origin 与开始时不同：拒绝。
	begin = decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "root", role: "admin"}))
	_ = json.Unmarshal(begin.PublicKey, &opts)
	w = doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "root", role: "admin",
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "x", "credential": key.register(opts, "https://evil.example")},
	})
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_verification_failed" {
		t.Fatalf("origin 不符的注册应失败，实际 %d：%s", w.Code, w.Body.String())
	}

	// 格式错误的凭证。
	begin = decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "root", role: "admin"}))
	w = doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "root", role: "admin",
		body: map[string]any{"challenge_id": begin.ChallengeID, "credential": map[string]any{"id": "abc"}},
	})
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_credential_invalid" {
		t.Fatalf("格式错误的凭证应返回 400，实际 %d：%s", w.Code, w.Body.String())
	}

	// 同一个凭证不能绑定两次。
	registerVirtualPasskey(t, h, key, "root", "admin", "Bitwarden")
	begin = decodeBegin(t, doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, user: "ops", role: "power_user"}))
	_ = json.Unmarshal(begin.PublicKey, &opts)
	w = doPasskeyCall(t, h, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", user: "ops", role: "power_user",
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "dup", "credential": key.register(opts, passkeyTestOrigin)},
	})
	if w.Code != http.StatusConflict || passkeyErrorCode(t, w) != "passkey_already_registered" {
		t.Fatalf("重复绑定应返回 409，实际 %d：%s", w.Code, w.Body.String())
	}
}

func passkeyItemPath(item map[string]any) string {
	return "/api/auth/passkeys/" + strconv.FormatInt(int64(item["id"].(float64)), 10)
}

func listPasskeyNames(t *testing.T, h http.Handler, user string, role string) []string {
	t.Helper()
	w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodGet, path: "/api/auth/passkeys", user: user, role: role})
	if w.Code != http.StatusOK {
		t.Fatalf("列表期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	items, ok := decodeJSONBody(t, w)["items"].([]any)
	if !ok {
		t.Fatalf("items 必须是数组（空列表为 []）：%s", w.Body.String())
	}
	names := make([]string, 0, len(items))
	for _, it := range items {
		names = append(names, it.(map[string]any)["name"].(string))
	}
	return names
}

func TestPasskeyRenameAndDeleteOwnership(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	fb.addAccount("ops", "power_user")
	h := passkeyTestRouter(s)
	rootItem := registerVirtualPasskey(t, h, newVirtualPasskey(t), "root", "admin", "Bitwarden")
	opsItem := registerVirtualPasskey(t, h, newVirtualPasskey(t), "ops", "power_user", "YubiKey")
	rootPath := passkeyItemPath(rootItem)

	// 不能修改或删除别人的通行密钥：与不存在的 id 一样返回 404，不泄露是否存在。
	w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPatch, path: rootPath, body: map[string]any{"name": "hijack"}, user: "ops", role: "power_user"})
	if w.Code != http.StatusNotFound || passkeyErrorCode(t, w) != "passkey_not_found" {
		t.Fatalf("改别人的通行密钥应返回 404，实际 %d：%s", w.Code, w.Body.String())
	}
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodDelete, path: rootPath, user: "ops", role: "power_user"})
	if w.Code != http.StatusNotFound || passkeyErrorCode(t, w) != "passkey_not_found" {
		t.Fatalf("删别人的通行密钥应返回 404，实际 %d：%s", w.Code, w.Body.String())
	}
	// 同名不同角色也不行（同一用户名可能同时存在于普通用户与高级用户表）。
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodDelete, path: rootPath, user: "root", role: "power_user"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("角色不同的同名账号不能删除，实际 %d：%s", w.Code, w.Body.String())
	}
	if names := listPasskeyNames(t, h, "root", "admin"); len(names) != 1 || names[0] != "Bitwarden" {
		t.Fatalf("root 的通行密钥不应被改动：%v", names)
	}

	// 参数校验。
	for _, tc := range []struct {
		path string
		body any
		code string
	}{
		{rootPath, map[string]any{"name": "  \t "}, "passkey_name_required"},
		{rootPath, map[string]any{"name": strings.Repeat("钥", passkeyNameMaxRunes+1)}, "passkey_name_too_long"},
		{rootPath, "not-json", "passkey_request_invalid"},
		{rootPath, nil, "passkey_request_invalid"},
		{"/api/auth/passkeys/abc", map[string]any{"name": "x"}, "passkey_id_invalid"},
		{"/api/auth/passkeys/0", map[string]any{"name": "x"}, "passkey_id_invalid"},
		{"/api/auth/passkeys/999", map[string]any{"name": "x"}, "passkey_not_found"},
	} {
		w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPatch, path: tc.path, body: tc.body, user: "root", role: "admin"})
		if w.Code < 400 || passkeyErrorCode(t, w) != tc.code {
			t.Fatalf("PATCH %s %v：期望 %s，实际 %d：%s", tc.path, tc.body, tc.code, w.Code, w.Body.String())
		}
		if msg, _ := decodeJSONBody(t, w)["error"].(string); msg == "" {
			t.Fatalf("错误响应必须带 error：%s", w.Body.String())
		}
	}

	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPatch, path: rootPath, body: map[string]any{"name": " 工作\n笔记本 "}, user: "root", role: "admin"})
	if w.Code != http.StatusOK {
		t.Fatalf("重命名期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	if body := decodeJSONBody(t, w); body["ok"] != true || body["item"].(map[string]any)["name"] != "工作 笔记本" {
		t.Fatalf("重命名响应不正确：%v", body)
	}
	if names := listPasskeyNames(t, h, "root", "admin"); len(names) != 1 || names[0] != "工作 笔记本" {
		t.Fatalf("重命名未生效：%v", names)
	}

	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodDelete, path: rootPath, user: "root", role: "admin"})
	if w.Code != http.StatusOK || decodeJSONBody(t, w)["ok"] != true {
		t.Fatalf("删除期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	w = doPasskeyCall(t, h, passkeyTestCall{method: http.MethodDelete, path: rootPath, user: "root", role: "admin"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("重复删除应返回 404，实际 %d", w.Code)
	}
	if names := listPasskeyNames(t, h, "root", "admin"); len(names) != 0 {
		t.Fatalf("删除后列表应为空：%v", names)
	}
	if names := listPasskeyNames(t, h, "ops", "power_user"); len(names) != 1 || names[0] != "YubiKey" {
		t.Fatalf("ops 的通行密钥不应受影响：%v", names)
	}
	_ = opsItem
}

func TestPasskeyManagementStaysAvailableWhenRoleNotAllowed(t *testing.T) {
	// 关闭 passkey_allow_all_users 后，普通用户不能再新增或登录，但仍可查看、改名、删除已有的通行密钥。
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("alice", "user")
	row, err := fb.InsertAccountPasskey(context.Background(), AccountPasskey{Role: "user", Username: "alice", UserHandle: []byte("h"), CredentialID: []byte("c"), PublicKey: []byte("k"), Name: "旧手机"})
	if err != nil {
		t.Fatal(err)
	}
	h := passkeyTestRouter(s)
	path := "/api/auth/passkeys/" + strconv.FormatInt(row.ID, 10)
	if names := listPasskeyNames(t, h, "alice", "user"); len(names) != 1 {
		t.Fatalf("应能看到已有通行密钥：%v", names)
	}
	if w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPatch, path: path, body: map[string]any{"name": "旧手机（停用）"}, user: "alice", role: "user"}); w.Code != http.StatusOK {
		t.Fatalf("应能改名，实际 %d：%s", w.Code, w.Body.String())
	}
	if w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodDelete, path: path, user: "alice", role: "user"}); w.Code != http.StatusOK {
		t.Fatalf("应能删除，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyRegisterBeginEnforcesLimit(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	for i := 0; i < passkeyMaxPerAccount; i++ {
		if _, err := fb.InsertAccountPasskey(context.Background(), AccountPasskey{Role: "admin", Username: "root", UserHandle: []byte("h"), CredentialID: []byte{byte(i)}, PublicKey: []byte("k")}); err != nil {
			t.Fatal(err)
		}
	}
	w := doPasskeyCall(t, passkeyTestRouter(s), passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", user: "root", role: "admin"})
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_limit_reached" {
		t.Fatalf("超过上限应返回 400，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyRegisterBeginRejectsCrossSiteOrigin(t *testing.T) {
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	w := doPasskeyCall(t, passkeyTestRouter(s), passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", user: "root", role: "admin", origin: "https://evil.example"})
	if w.Code != http.StatusForbidden || passkeyErrorCode(t, w) != "passkey_origin_mismatch" {
		t.Fatalf("跨站发起注册应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyRoutesRequireSessionOnRealRouter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s, fb := newPasskeyTestServer(t, nil)
	fb.addAccount("root", "admin")
	r := s.RouterWeb()

	// 管理接口挂在 authSession 后面：没有会话 cookie（或 cookie 无效）一律 401。
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/auth/passkeys"},
		{http.MethodPost, "/api/auth/passkeys/register/begin"},
		{http.MethodPost, "/api/auth/passkeys/register/finish"},
		{http.MethodPatch, "/api/auth/passkeys/1"},
		{http.MethodDelete, "/api/auth/passkeys/1"},
	} {
		for _, cookie := range []string{"", "forged.payload"} {
			headers := map[string]string{}
			if cookie != "" {
				headers["Cookie"] = sessionCookieName + "=" + cookie
			}
			w := doPasskeyCall(t, r, passkeyTestCall{method: rt.method, path: rt.path, body: map[string]any{}, headers: headers})
			if w.Code != http.StatusUnauthorized || decodeJSONBody(t, w)["error"] != "unauthorized" {
				t.Fatalf("%s %s（cookie=%q）应返回 401，实际 %d：%s", rt.method, rt.path, cookie, w.Code, w.Body.String())
			}
		}
	}

	// 登录接口公开：不需要会话与 X-CSRF-Token；空请求体等同于不带用户名。
	w := doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/login/begin"})
	begin := decodeBegin(t, w)
	var opts testRequestOptions
	if err := json.Unmarshal(begin.PublicKey, &opts); err != nil || opts.RPID != "dash.example.org" || opts.Challenge == "" {
		t.Fatalf("login/begin 响应不正确：%s", w.Body.String())
	}
	w = doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/login/finish", body: map[string]any{"challenge_id": "unknown", "credential": map[string]any{"id": "x"}}})
	if w.Code != http.StatusBadRequest || passkeyErrorCode(t, w) != "passkey_challenge_invalid" {
		t.Fatalf("login/finish 应直接进入处理器，实际 %d：%s", w.Code, w.Body.String())
	}
}

func TestPasskeyLoginRequiresSessions(t *testing.T) {
	s, _ := newPasskeyTestServer(t, func(c *Config) { c.SessionHours = 0 })
	h := passkeyTestRouter(s)
	for _, path := range []string{"/api/auth/passkeys/login/begin", "/api/auth/passkeys/login/finish"} {
		w := doPasskeyCall(t, h, passkeyTestCall{method: http.MethodPost, path: path, body: map[string]any{}})
		if w.Code != http.StatusBadRequest || decodeJSONBody(t, w)["error"] != "session_disabled" {
			t.Fatalf("%s：禁用会话时应返回 session_disabled，实际 %d：%s", path, w.Code, w.Body.String())
		}
	}
}

func TestPasskeyUserHandleIsStablePerAccount(t *testing.T) {
	s, _ := newPasskeyTestServer(t, nil)
	a1, _ := s.passkeyUserHandle("power_user", "alice", nil)
	a2, _ := s.passkeyUserHandle("power_user", "alice", nil)
	u, _ := s.passkeyUserHandle("user", "alice", nil)
	b, _ := s.passkeyUserHandle("power_user", "bob", nil)
	if len(a1) != 32 || !bytes.Equal(a1, a2) {
		t.Fatalf("同一账号的 user handle 应稳定：%x %x", a1, a2)
	}
	if bytes.Equal(a1, u) || bytes.Equal(a1, b) {
		t.Fatal("不同角色或用户名的 user handle 必须不同")
	}
	stored := []AccountPasskey{{UserHandle: []byte("stored-handle")}}
	if got, _ := s.passkeyUserHandle("power_user", "alice", stored); string(got) != "stored-handle" {
		t.Fatalf("已有凭证时应复用库里的 user handle：%q", got)
	}

	rows := passkeyRowsForRP([]AccountPasskey{{ID: 1, RPID: "dash.example.org"}, {ID: 2, RPID: ""}, {ID: 3, RPID: "localhost"}}, "dash.example.org")
	if len(rows) != 2 || rows[0].ID != 1 || rows[1].ID != 2 {
		t.Fatalf("应只保留当前 RP ID（或未记录 RP ID）的凭证：%+v", rows)
	}
}

func TestSanitizePasskeyName(t *testing.T) {
	cases := map[string]string{
		"  Bitwarden  ":                  "Bitwarden",
		"工作\t\t笔记本\r\n":                  "工作 笔记本",
		"a\u0000b\u007fc":                "abc",
		"\U0001F468\u200D\U0001F4BB 开发机": "\U0001F468\u200D\U0001F4BB 开发机",
		"　全角空格　保留词间":                     "全角空格 保留词间",
	}
	for in, want := range cases {
		if got := sanitizePasskeyName(in); got != want {
			t.Fatalf("sanitizePasskeyName(%q)=%q，期望 %q", in, got, want)
		}
	}
	if got := truncateRunes(strings.Repeat("钥", 70), passkeyNameMaxRunes); utf8.RuneCountInString(got) != passkeyNameMaxRunes {
		t.Fatalf("截断应按字符计数：%d", utf8.RuneCountInString(got))
	}
}

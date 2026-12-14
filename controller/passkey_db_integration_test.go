package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// 通行密钥的数据库集成测试：只在设置了 GPUOPS_TEST_DATABASE_URL 时运行（见 openIntegrationStore）。
// 覆盖 account_passkeys 的 SQL、账号删除/降级时的清理，以及经过真实 authSession + CSRF 的完整 Web 流程。

func passkeyIntegrationSuffix() string {
	return fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffffff)
}

func cleanupPasskeyIntegrationAccount(t *testing.T, store *Store, username string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = store.db.Exec(`DELETE FROM account_passkeys WHERE username=$1`, username)
		_, _ = store.db.Exec(`DELETE FROM power_users WHERE username=$1`, username)
	})
}

func TestIntegrationPasskeyStoreCRUD(t *testing.T) {
	store := openIntegrationStore(t)
	ctx := context.Background()
	username := "pkc" + passkeyIntegrationSuffix()
	other := username + "o"
	cleanupPasskeyIntegrationAccount(t, store, username)
	cleanupPasskeyIntegrationAccount(t, store, other)

	credID := []byte("cred-" + username)
	before := time.Now().Add(-time.Minute)
	row, err := store.InsertAccountPasskey(ctx, AccountPasskey{
		Role:            "power_user",
		Username:        username,
		UserHandle:      []byte("handle-" + username),
		CredentialID:    credID,
		PublicKey:       []byte{0xa5, 0x01, 0x02},
		AttestationType: "none", AttestationFormat: "none",
		SignCount:      5,
		Transports:     []string{"usb", "NFC", "usb", "bad value"},
		BackupEligible: false,
		RPID:           "dash.example.org",
		Name:           "YubiKey 5C",
	})
	if err != nil {
		t.Fatalf("插入通行密钥失败：%v", err)
	}
	if row.ID <= 0 || row.Role != "power_user" || row.Username != username || row.SignCount != 5 || row.Name != "YubiKey 5C" || row.RPID != "dash.example.org" {
		t.Fatalf("返回的行不正确：%+v", row)
	}
	if len(row.AAGUID) != 0 || row.LastUsedAt != nil || row.CloneWarning {
		t.Fatalf("空 AAGUID 应存为 NULL，last_used_at 为空：%+v", row)
	}
	if fmt.Sprint(row.Transports) != "[usb nfc]" {
		t.Fatalf("transports 应规范化去重：%v", row.Transports)
	}
	if row.CreatedAt.Before(before) || row.CreatedAt.After(time.Now().Add(time.Minute)) {
		t.Fatalf("created_at 不合理：%v", row.CreatedAt)
	}

	// credential_id 全局唯一：同一个凭证不能绑定到第二个账号。
	_, err = store.InsertAccountPasskey(ctx, AccountPasskey{Role: "user", Username: other, UserHandle: []byte("h2"), CredentialID: credID, PublicKey: []byte{1}})
	if !errors.Is(err, errAccountPasskeyDuplicate) {
		t.Fatalf("重复 credential_id 应返回 errAccountPasskeyDuplicate，实际 %v", err)
	}
	// role 只允许三种账号。
	_, err = store.db.Exec(`INSERT INTO account_passkeys(role, username, user_handle, credential_id, public_key) VALUES('root', $1, '\x01', '\x02', '\x03')`, other)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
		t.Fatalf("非法 role 应被 CHECK 约束拒绝，实际 %v", err)
	}

	got, ok, err := store.GetAccountPasskeyByCredentialID(ctx, credID)
	if err != nil || !ok || got.ID != row.ID || !bytes.Equal(got.UserHandle, []byte("handle-"+username)) || !bytes.Equal(got.PublicKey, []byte{0xa5, 0x01, 0x02}) {
		t.Fatalf("按 credential_id 查询失败：%+v ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := store.GetAccountPasskeyByCredentialID(ctx, []byte("missing-"+username)); ok || err != nil {
		t.Fatalf("不存在的凭证应返回 ok=false：ok=%v err=%v", ok, err)
	}
	if n, err := store.CountAccountPasskeys(ctx, "power_user", username); err != nil || n != 1 {
		t.Fatalf("计数应为 1：%d %v", n, err)
	}
	if rows, err := store.ListAccountPasskeys(ctx, "user", username); err != nil || len(rows) != 0 {
		t.Fatalf("同名不同角色不应列出：%v %v", rows, err)
	}

	// 签名计数只增不减，clone_warning 一旦置位不会被清除。
	used1 := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	if err := store.RecordAccountPasskeyLogin(ctx, row.ID, 3, false, true, used1); err != nil {
		t.Fatal(err)
	}
	got, _, _ = store.GetAccountPasskeyByCredentialID(ctx, credID)
	if got.SignCount != 5 || !got.BackupState || got.LastUsedAt == nil || !got.LastUsedAt.Equal(used1) {
		t.Fatalf("较小的计数不应覆盖：%+v", got)
	}
	if err := store.RecordAccountPasskeyLogin(ctx, row.ID, 9, true, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAccountPasskeyLogin(ctx, row.ID, 10, false, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _, _ = store.GetAccountPasskeyByCredentialID(ctx, credID)
	if got.SignCount != 10 || !got.CloneWarning || got.BackupState {
		t.Fatalf("计数应为 10 且保留 clone_warning：%+v", got)
	}

	// 改名与删除只作用于本人（角色 + 用户名都要匹配）。
	if _, ok, err := store.RenameAccountPasskey(ctx, "power_user", other, row.ID, "x"); ok || err != nil {
		t.Fatalf("别人不能改名：ok=%v err=%v", ok, err)
	}
	if _, ok, err := store.RenameAccountPasskey(ctx, "user", username, row.ID, "x"); ok || err != nil {
		t.Fatalf("角色不符不能改名：ok=%v err=%v", ok, err)
	}
	renamed, ok, err := store.RenameAccountPasskey(ctx, "power_user", username, row.ID, "备用钥匙")
	if err != nil || !ok || renamed.Name != "备用钥匙" || renamed.SignCount != 10 {
		t.Fatalf("改名失败：%+v ok=%v err=%v", renamed, ok, err)
	}
	if ok, err := store.DeleteAccountPasskey(ctx, "admin", username, row.ID); ok || err != nil {
		t.Fatalf("角色不符不能删除：ok=%v err=%v", ok, err)
	}
	if ok, err := store.DeleteAccountPasskey(ctx, "power_user", username, row.ID); !ok || err != nil {
		t.Fatalf("删除失败：ok=%v err=%v", ok, err)
	}
	if n, _ := store.CountAccountPasskeys(ctx, "power_user", username); n != 0 {
		t.Fatalf("删除后计数应为 0：%d", n)
	}
}

func TestIntegrationPasskeyCleanupFollowsAccountLifecycle(t *testing.T) {
	store := openIntegrationStore(t)
	ctx := context.Background()
	username := "pkl" + passkeyIntegrationSuffix()
	renamed := username + "r"
	cleanupPasskeyIntegrationAccount(t, store, username)
	cleanupPasskeyIntegrationAccount(t, store, renamed)

	seq := 0
	insert := func(role string, name string) {
		t.Helper()
		seq++
		if _, err := store.InsertAccountPasskey(ctx, AccountPasskey{Role: role, Username: name, UserHandle: []byte("h-" + role), CredentialID: []byte(fmt.Sprintf("c-%s-%d", username, seq)), PublicKey: []byte{1}}); err != nil {
			t.Fatalf("插入 %s/%s 失败：%v", role, name, err)
		}
	}
	count := func(role string, name string) int {
		t.Helper()
		n, err := store.CountAccountPasskeys(ctx, role, name)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	addPowerUser := func() {
		t.Helper()
		if _, err := store.db.Exec(`INSERT INTO power_users(username, password_hash) VALUES ($1, 'x')`, username); err != nil {
			t.Fatalf("插入高级用户失败：%v", err)
		}
	}

	// 删除高级用户：只清理 power_user 身份的通行密钥，同名普通用户的不受影响。
	addPowerUser()
	insert("power_user", username)
	insert("user", username)
	if err := store.DeletePowerUser(ctx, username); err != nil {
		t.Fatal(err)
	}
	if count("power_user", username) != 0 || count("user", username) != 1 {
		t.Fatalf("删除高级用户后：power_user=%d user=%d", count("power_user", username), count("user", username))
	}
	if err := store.DeletePowerUser(ctx, username); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("删除不存在的高级用户应返回 sql.ErrNoRows，实际 %v", err)
	}

	// 降级为普通用户：power_user 身份的通行密钥失效。
	addPowerUser()
	insert("power_user", username)
	if err := store.DemotePowerUserToPlatformUser(ctx, username); err != nil {
		t.Fatal(err)
	}
	if count("power_user", username) != 0 || count("user", username) != 1 {
		t.Fatalf("降级后：power_user=%d user=%d", count("power_user", username), count("user", username))
	}

	// 用户名变更与账号删除使用的事务辅助函数。
	if err := store.WithTx(ctx, func(tx *sql.Tx) error { return renameAccountPasskeysTx(ctx, tx, "user", username, renamed) }); err != nil {
		t.Fatal(err)
	}
	if count("user", username) != 0 || count("user", renamed) != 1 {
		t.Fatalf("改名后：旧=%d 新=%d", count("user", username), count("user", renamed))
	}
	if err := store.WithTx(ctx, func(tx *sql.Tx) error { return deleteAccountPasskeysTx(ctx, tx, "user", renamed) }); err != nil {
		t.Fatal(err)
	}
	if count("user", renamed) != 0 {
		t.Fatalf("删除账号后应清空：%d", count("user", renamed))
	}
}

// TestIntegrationPasskeyWebFlow 走真实路由、真实 authSession 与 CSRF：注册 → /auth/me → 两种登录 → 改名 → 删除。
func TestIntegrationPasskeyWebFlow(t *testing.T) {
	store := openIntegrationStore(t)
	gin.SetMode(gin.TestMode)
	username := "pkw" + passkeyIntegrationSuffix()
	cleanupPasskeyIntegrationAccount(t, store, username)
	if _, err := store.db.Exec(`INSERT INTO power_users(username, password_hash) VALUES ($1, 'x')`, username); err != nil {
		t.Fatalf("插入高级用户失败：%v", err)
	}

	cfg := Config{AdminToken: "admin-token-value", AgentToken: "agent-token-value", SessionHours: 12, AuthSecret: passkeyTestAuthSecret}
	if err := cfg.validatePasskey(); err != nil {
		t.Fatal(err)
	}
	s := NewServer(cfg, store)
	r := s.RouterWeb()

	nonce := "nonce-" + username
	token, err := signSession(passkeyTestAuthSecret, sessionPayload{Username: username, Role: "power_user", ExpUnix: time.Now().Add(time.Hour).Unix(), Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	session := map[string]string{"Cookie": sessionCookieName + "=" + token}
	withCSRF := map[string]string{"Cookie": sessionCookieName + "=" + token, "X-CSRF-Token": nonce}

	w := doPasskeyCall(t, r, passkeyTestCall{method: http.MethodGet, path: "/api/auth/passkeys", headers: session})
	if body := decodeJSONBody(t, w); w.Code != http.StatusOK || body["allowed"] != true || len(body["items"].([]any)) != 0 {
		t.Fatalf("初始列表不正确：%d %s", w.Code, w.Body.String())
	}

	// 写操作必须带 CSRF token。
	w = doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, headers: session})
	if w.Code != http.StatusForbidden || decodeJSONBody(t, w)["error"] != "csrf_required" {
		t.Fatalf("缺少 CSRF 应返回 403 csrf_required，实际 %d：%s", w.Code, w.Body.String())
	}

	key := newVirtualPasskey(t)
	begin := decodeBegin(t, doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPost, path: "/api/auth/passkeys/register/begin", body: map[string]any{}, headers: withCSRF}))
	var creation testCreationOptions
	if err := json.Unmarshal(begin.PublicKey, &creation); err != nil {
		t.Fatal(err)
	}
	if creation.RP.ID != "dash.example.org" || creation.User.Name != username {
		t.Fatalf("注册选项不正确：%s", begin.PublicKey)
	}
	w = doPasskeyCall(t, r, passkeyTestCall{
		method: http.MethodPost, path: "/api/auth/passkeys/register/finish", headers: withCSRF,
		body: map[string]any{"challenge_id": begin.ChallengeID, "name": "Bitwarden", "credential": key.register(creation, passkeyTestOrigin)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("register/finish 期望 200，实际 %d：%s", w.Code, w.Body.String())
	}
	item := decodeJSONBody(t, w)["item"].(map[string]any)

	w = doPasskeyCall(t, r, passkeyTestCall{method: http.MethodGet, path: "/api/auth/me", headers: session})
	me := decodeJSONBody(t, w)
	if w.Code != http.StatusOK || me["authenticated"] != true || me["role"] != "power_user" || me["passkey_allowed"] != true || me["passkey_count"] != float64(1) || me["passkey_allow_all_users"] != false {
		t.Fatalf("/auth/me 通行密钥字段不正确：%d %s", w.Code, w.Body.String())
	}

	// 可发现凭证登录：不带会话、不带 CSRF。
	loginBegin, request := beginPasskeyLogin(t, r, "")
	w = finishPasskeyLogin(t, r, loginBegin.ChallengeID, key.assert(request, passkeyTestOrigin, true), "")
	if w.Code != http.StatusOK || decodeJSONBody(t, w)["username"] != username || sessionCookieFrom(t, w) == nil {
		t.Fatalf("通行密钥登录失败：%d %s", w.Code, w.Body.String())
	}
	var lastUsed sql.NullTime
	var lastLogin sql.NullTime
	if err := store.db.QueryRow(`SELECT last_used_at FROM account_passkeys WHERE credential_id=$1`, key.credentialID).Scan(&lastUsed); err != nil || !lastUsed.Valid {
		t.Fatalf("登录后 last_used_at 应已记录：%v %v", lastUsed, err)
	}
	if err := store.db.QueryRow(`SELECT last_login_at FROM power_users WHERE username=$1`, username).Scan(&lastLogin); err != nil || !lastLogin.Valid {
		t.Fatalf("登录后 power_users.last_login_at 应已记录：%v %v", lastLogin, err)
	}

	// 带用户名登录，并用新签发的会话访问 /auth/me。
	loginBegin, request = beginPasskeyLogin(t, r, username)
	if len(request.AllowCredentials) != 1 {
		t.Fatalf("allowCredentials 应包含已绑定的凭证：%s", loginBegin.PublicKey)
	}
	w = finishPasskeyLogin(t, r, loginBegin.ChallengeID, key.assert(request, passkeyTestOrigin, false), "")
	cookie := sessionCookieFrom(t, w)
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("带用户名登录失败：%d %s", w.Code, w.Body.String())
	}
	w = doPasskeyCall(t, r, passkeyTestCall{method: http.MethodGet, path: "/api/auth/me", headers: map[string]string{"Cookie": sessionCookieName + "=" + cookie.Value}})
	if decodeJSONBody(t, w)["username"] != username {
		t.Fatalf("通行密钥签发的会话无法用于 /auth/me：%s", w.Body.String())
	}

	path := passkeyItemPath(item)
	if w := doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPatch, path: path, body: map[string]any{"name": "保险库"}, headers: session}); w.Code != http.StatusForbidden {
		t.Fatalf("改名缺少 CSRF 应返回 403，实际 %d", w.Code)
	}
	if w := doPasskeyCall(t, r, passkeyTestCall{method: http.MethodPatch, path: path, body: map[string]any{"name": "保险库"}, headers: withCSRF}); w.Code != http.StatusOK {
		t.Fatalf("改名失败：%d %s", w.Code, w.Body.String())
	}
	if w := doPasskeyCall(t, r, passkeyTestCall{method: http.MethodDelete, path: path, headers: withCSRF}); w.Code != http.StatusOK {
		t.Fatalf("删除失败：%d %s", w.Code, w.Body.String())
	}

	// 凭证删除后不能再登录。
	loginBegin, request = beginPasskeyLogin(t, r, "")
	w = finishPasskeyLogin(t, r, loginBegin.ChallengeID, key.assert(request, passkeyTestOrigin, true), "")
	if w.Code != http.StatusUnauthorized || passkeyErrorCode(t, w) != "passkey_unknown_credential" {
		t.Fatalf("已删除的凭证应返回 401 passkey_unknown_credential，实际 %d：%s", w.Code, w.Body.String())
	}
}

-- 0090_account_passkeys.sql：WebAuthn 通行密钥（Passkey）凭证
--
-- 1) 三类账号（admin / power_user / user）共用一张表，凭证按 (role, username) 归属。
--    普通用户能否使用通行密钥由控制器配置 passkey_allow_all_users 决定，表结构不限制角色，
--    打开配置后普通用户可以直接注册与登录。
-- 2) user_handle 是每个 (role, username) 首次注册时生成的随机值，之后注册的凭证复用同一个值；
--    可发现凭证（Bitwarden、平台验证器）登录时用它和 credential_id 一起映射回账号。
-- 3) rp_id 记录注册时的 RP ID（如 dash.example.org）。凭证只能在同一 RP ID 下使用。
-- 4) 账号删除、高级用户删除或降级、用户名变更时，控制器在同一事务里清理或改名对应凭证。

CREATE TABLE IF NOT EXISTS account_passkeys (
    id BIGSERIAL PRIMARY KEY,
    role TEXT NOT NULL,
    username TEXT NOT NULL,
    user_handle BYTEA NOT NULL,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    attestation_format TEXT NOT NULL DEFAULT '',
    aaguid BYTEA,
    sign_count BIGINT NOT NULL DEFAULT 0,
    clone_warning BOOLEAN NOT NULL DEFAULT FALSE,
    transports TEXT NOT NULL DEFAULT '', -- 逗号分隔，如 internal,hybrid
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    rp_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    CONSTRAINT account_passkeys_role_check
        CHECK (role IN ('admin', 'power_user', 'user')),
    CONSTRAINT account_passkeys_sign_count_check
        CHECK (sign_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_account_passkeys_role_username
ON account_passkeys(role, username);

CREATE INDEX IF NOT EXISTS idx_account_passkeys_user_handle
ON account_passkeys(user_handle);

package main

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/lib/pq"
)

var errAccountPasskeyDuplicate = errors.New("passkey_already_registered")

// AccountPasskey 对应 account_passkeys 表的一行（WebAuthn 凭证记录）。
type AccountPasskey struct {
	ID                int64
	Role              string
	Username          string
	UserHandle        []byte
	CredentialID      []byte
	PublicKey         []byte
	AttestationType   string
	AttestationFormat string
	AAGUID            []byte
	SignCount         uint32
	CloneWarning      bool
	Transports        []string
	BackupEligible    bool
	BackupState       bool
	RPID              string
	Name              string
	CreatedAt         time.Time
	LastUsedAt        *time.Time
}

const accountPasskeyColumns = `id, role, username, user_handle, credential_id, public_key,
       attestation_type, attestation_format, aaguid, sign_count, clone_warning, transports,
       backup_eligible, backup_state, rp_id, name, created_at, last_used_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAccountPasskey(row rowScanner) (AccountPasskey, error) {
	var out AccountPasskey
	var signCount int64
	var transports string
	var lastUsed sql.NullTime
	if err := row.Scan(
		&out.ID, &out.Role, &out.Username, &out.UserHandle, &out.CredentialID, &out.PublicKey,
		&out.AttestationType, &out.AttestationFormat, &out.AAGUID, &signCount, &out.CloneWarning, &transports,
		&out.BackupEligible, &out.BackupState, &out.RPID, &out.Name, &out.CreatedAt, &lastUsed,
	); err != nil {
		return AccountPasskey{}, err
	}
	out.SignCount = clampSignCount(signCount)
	out.Transports = splitPasskeyTransports(transports)
	if lastUsed.Valid {
		t := lastUsed.Time
		out.LastUsedAt = &t
	}
	return out, nil
}

func clampSignCount(v int64) uint32 {
	if v <= 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// normalizePasskeyTransports 只保留 WebAuthn 定义风格的传输方式标记（小写字母、数字、连字符），去重并限制数量。
func normalizePasskeyTransports(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || len(t) > 32 {
			continue
		}
		valid := true
		for _, r := range t {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func splitPasskeyTransports(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	return normalizePasskeyTransports(strings.Split(raw, ","))
}

func (s *Store) ListAccountPasskeys(ctx context.Context, role string, username string) ([]AccountPasskey, error) {
	role = normalizeAuthAccountRole(role)
	username = strings.TrimSpace(username)
	if role == "" || username == "" {
		return []AccountPasskey{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+accountPasskeyColumns+`
FROM account_passkeys
WHERE role=$1 AND username=$2
ORDER BY created_at, id`, role, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AccountPasskey, 0)
	for rows.Next() {
		item, err := scanAccountPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) CountAccountPasskeys(ctx context.Context, role string, username string) (int, error) {
	role = normalizeAuthAccountRole(role)
	username = strings.TrimSpace(username)
	if role == "" || username == "" {
		return 0, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_passkeys WHERE role=$1 AND username=$2`, role, username).Scan(&n)
	return n, err
}

func (s *Store) GetAccountPasskeyByCredentialID(ctx context.Context, credentialID []byte) (AccountPasskey, bool, error) {
	if len(credentialID) == 0 {
		return AccountPasskey{}, false, nil
	}
	item, err := scanAccountPasskey(s.db.QueryRowContext(ctx, `
SELECT `+accountPasskeyColumns+`
FROM account_passkeys
WHERE credential_id=$1`, credentialID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AccountPasskey{}, false, nil
		}
		return AccountPasskey{}, false, err
	}
	return item, true, nil
}

func (s *Store) InsertAccountPasskey(ctx context.Context, in AccountPasskey) (AccountPasskey, error) {
	role := normalizeAuthAccountRole(in.Role)
	username := strings.TrimSpace(in.Username)
	if role == "" || username == "" {
		return AccountPasskey{}, errors.New("role/username 不能为空")
	}
	if len(in.UserHandle) == 0 || len(in.CredentialID) == 0 || len(in.PublicKey) == 0 {
		return AccountPasskey{}, errors.New("通行密钥凭证数据不完整")
	}
	var aaguid any
	if len(in.AAGUID) > 0 {
		aaguid = in.AAGUID
	}
	item, err := scanAccountPasskey(s.db.QueryRowContext(ctx, `
INSERT INTO account_passkeys(
  role, username, user_handle, credential_id, public_key,
  attestation_type, attestation_format, aaguid, sign_count, clone_warning, transports,
  backup_eligible, backup_state, rp_id, name
)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
RETURNING `+accountPasskeyColumns,
		role, username, in.UserHandle, in.CredentialID, in.PublicKey,
		strings.TrimSpace(in.AttestationType), strings.TrimSpace(in.AttestationFormat), aaguid, int64(in.SignCount), in.CloneWarning,
		strings.Join(normalizePasskeyTransports(in.Transports), ","),
		in.BackupEligible, in.BackupState, strings.TrimSpace(in.RPID), in.Name,
	))
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return AccountPasskey{}, errAccountPasskeyDuplicate
		}
		return AccountPasskey{}, err
	}
	return item, nil
}

func (s *Store) RenameAccountPasskey(ctx context.Context, role string, username string, id int64, name string) (AccountPasskey, bool, error) {
	role = normalizeAuthAccountRole(role)
	username = strings.TrimSpace(username)
	if role == "" || username == "" || id <= 0 {
		return AccountPasskey{}, false, nil
	}
	item, err := scanAccountPasskey(s.db.QueryRowContext(ctx, `
UPDATE account_passkeys
SET name=$4
WHERE id=$1 AND role=$2 AND username=$3
RETURNING `+accountPasskeyColumns, id, role, username, name))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AccountPasskey{}, false, nil
		}
		return AccountPasskey{}, false, err
	}
	return item, true, nil
}

func (s *Store) DeleteAccountPasskey(ctx context.Context, role string, username string, id int64) (bool, error) {
	role = normalizeAuthAccountRole(role)
	username = strings.TrimSpace(username)
	if role == "" || username == "" || id <= 0 {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM account_passkeys WHERE id=$1 AND role=$2 AND username=$3`, id, role, username)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecordAccountPasskeyLogin 在登录成功后更新签名计数、克隆告警、备份状态与最近使用时间。
// 签名计数只增不减，两个并发登录不会把计数写回更小的值。
func (s *Store) RecordAccountPasskeyLogin(ctx context.Context, id int64, signCount uint32, cloneWarning bool, backupState bool, usedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE account_passkeys
SET sign_count=GREATEST(sign_count, $2),
    clone_warning=(clone_warning OR $3),
    backup_state=$4,
    last_used_at=$5
WHERE id=$1`, id, int64(signCount), cloneWarning, backupState, usedAt)
	return err
}

// deleteAccountPasskeysTx 在删除账号（或删除该角色的账号行）的事务里清理通行密钥，
// 避免以后同名新账号继承旧凭证。
func deleteAccountPasskeysTx(ctx context.Context, tx *sql.Tx, role string, username string) error {
	role = normalizeAuthAccountRole(role)
	username = strings.TrimSpace(username)
	if role == "" || username == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM account_passkeys WHERE role=$1 AND username=$2`, role, username)
	return err
}

// renameAccountPasskeysTx 在用户名变更的事务里同步通行密钥归属；user_handle 不变，
// 验证器里已保存的可发现凭证仍能映射回同一账号。
func renameAccountPasskeysTx(ctx context.Context, tx *sql.Tx, role string, oldUsername string, newUsername string) error {
	role = normalizeAuthAccountRole(role)
	oldUsername = strings.TrimSpace(oldUsername)
	newUsername = strings.TrimSpace(newUsername)
	if role == "" || oldUsername == "" || newUsername == "" || oldUsername == newUsername {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE account_passkeys SET username=$3 WHERE role=$1 AND username=$2`, role, oldUsername, newUsername)
	return err
}

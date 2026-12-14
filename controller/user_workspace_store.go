package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lib/pq"
)

// 用户侧节点看板、占卡声明、同节点约卡与积分申请的存储实现（表结构见迁移 0091），
// 以及同节点身份互见记录 node_peer_contacts（迁移 0092）。
//
// 这些表的时间列都是 TIMESTAMPTZ，读出后统一换算到北京时间再返回；
// 业务判断（是否过期、限流窗口）使用调用方传入的 now，避免应用与数据库时钟混用。

// 事务级 advisory lock 的命名空间（两参数形式，与 HA 同步使用的单参数锁互不冲突）。
const (
	advisoryLockGPUNotice     = 91001
	advisoryLockGPURequest    = 91002
	advisoryLockPointsRequest = 91003
)

func lockWorkspaceKeyTx(ctx context.Context, tx *sql.Tx, namespace int, key string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))`, namespace, key)
	return err
}

func beijingTimePtr(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := inBeijing(v.Time)
	return &t
}

// ---------- 节点映射与只读快照 ----------

// ListUserNodeMappings 返回平台用户绑定的全部（节点, 本地账号），按节点、本地账号排序。
func (s *Store) ListUserNodeMappings(ctx context.Context, username string) ([]UserNodeAccount, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return []UserNodeAccount{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT node_id, local_username, billing_username, created_at, updated_at
FROM user_node_accounts
WHERE billing_username=$1
ORDER BY node_id, local_username
LIMIT 5000`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserNodeAccount, 0)
	for rows.Next() {
		var v UserNodeAccount
		if err := rows.Scan(&v.NodeID, &v.LocalUsername, &v.BillingUsername, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		v.NodeID = strings.TrimSpace(v.NodeID)
		v.LocalUsername = strings.TrimSpace(v.LocalUsername)
		v.CreatedAt = asBeijingWallTime(v.CreatedAt)
		v.UpdatedAt = asBeijingWallTime(v.UpdatedAt)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListNodeMappedUsernames 返回各节点上已绑定的平台用户名（去重、升序），键为 node_id。
func (s *Store) ListNodeMappedUsernames(ctx context.Context, nodeIDs []string) (map[string][]string, error) {
	ids := uniqTrim(nodeIDs)
	out := make(map[string][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT node_id, TRIM(billing_username) AS username
FROM user_node_accounts
WHERE node_id = ANY($1)
  AND TRIM(billing_username) <> ''
ORDER BY node_id, username`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID, username string
		if err := rows.Scan(&nodeID, &username); err != nil {
			return nil, err
		}
		nodeID = strings.TrimSpace(nodeID)
		out[nodeID] = append(out[nodeID], username)
	}
	return out, rows.Err()
}

// LookupRealNames 返回 username -> 真实姓名（普通/高级用户取 user_accounts，管理员取 admin_profiles）。
// 没有登记姓名的用户名不出现在结果中。只读取姓名，不读取邮箱、电话、学号等字段。
func (s *Store) LookupRealNames(ctx context.Context, usernames []string) (map[string]string, error) {
	names := uniqTrim(usernames)
	out := make(map[string]string, len(names))
	if len(names) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT x.username,
       COALESCE(NULLIF(TRIM(ua.real_name), ''), NULLIF(TRIM(ap.real_name), ''), '')
FROM unnest($1::text[]) AS x(username)
LEFT JOIN user_accounts ua ON ua.username = x.username
LEFT JOIN admin_profiles ap ON ap.username = x.username`, pq.Array(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var username, realName string
		if err := rows.Scan(&username, &realName); err != nil {
			return nil, err
		}
		if realName = strings.TrimSpace(realName); realName != "" {
			out[username] = realName
		}
	}
	return out, rows.Err()
}

// GetNodeMonitorStatus 读取单个节点的整机 / 逐 GPU 实时指标；节点从未上报监控数据时返回 found=false。
func (s *Store) GetNodeMonitorStatus(ctx context.Context, nodeID string) (NodeMonitorStatus, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeMonitorStatus{}, false, nil
	}
	var item NodeMonitorStatus
	var uptime int64
	var devicesRaw []byte
	err := s.db.QueryRowContext(ctx, `
SELECT node_id, report_ts, metrics_available, host_cpu_percent,
       host_memory_total_mb, host_memory_used_mb,
       host_load_1, host_load_5, host_load_15, host_uptime_seconds,
       agent_memory_mb, COALESCE(gpu_devices, '[]'::jsonb)
FROM node_monitor_status
WHERE node_id=$1`, nodeID).Scan(
		&item.NodeID,
		&item.ReportTS,
		&item.MonitorMetricsAvailable,
		&item.HostCPUPercent,
		&item.HostMemoryTotalMB,
		&item.HostMemoryUsedMB,
		&item.HostLoad1,
		&item.HostLoad5,
		&item.HostLoad15,
		&uptime,
		&item.AgentMemoryMB,
		&devicesRaw,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeMonitorStatus{}, false, nil
	}
	if err != nil {
		return NodeMonitorStatus{}, false, err
	}
	if uptime > 0 {
		item.HostUptimeSeconds = uint64(uptime)
	}
	if err := json.Unmarshal(devicesRaw, &item.GPUDevices); err != nil {
		return NodeMonitorStatus{}, false, err
	}
	item.GPUDevices = normalizeMonitorGPUDevices(item.GPUDevices)
	item.ReportTS = asBeijingWallTime(item.ReportTS)
	return item, true, nil
}

// GetLatestNodeRuntimeSnapshot 读取节点最近一次运行时快照（不读取 SSH 在线用户名单）。
func (s *Store) GetLatestNodeRuntimeSnapshot(ctx context.Context, nodeID string) (NodeRuntimeSnapshot, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeRuntimeSnapshot{}, false, nil
	}
	var x NodeRuntimeSnapshot
	err := s.db.QueryRowContext(ctx, `
SELECT report_id, node_id, report_ts, cpu_percent_sum, memory_mb_sum,
       gpu_process_count, cpu_process_count, ssh_user_count, cost_total
FROM node_runtime_snapshots
WHERE node_id=$1
ORDER BY report_ts DESC
LIMIT 1`, nodeID).Scan(
		&x.ReportID, &x.NodeID, &x.ReportTS, &x.CPUPercentSum, &x.MemoryMBSum,
		&x.GPUProcessCount, &x.CPUProcessCount, &x.SSHUserCount, &x.CostTotal,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeRuntimeSnapshot{}, false, nil
	}
	if err != nil {
		return NodeRuntimeSnapshot{}, false, err
	}
	normalizeNodeRuntimeSnapshotTimes(&x)
	return x, true, nil
}

// ---------- 占卡声明 ----------

const nodeGPUNoticeColumns = `id, node_id, username, gpu_indices_json, task_type, note, allow_request,
       starts_at, expires_at, status, created_at, updated_at`

func scanNodeGPUNotice(row interface{ Scan(dest ...any) error }) (NodeGPUNotice, error) {
	var n NodeGPUNotice
	var gpuRaw string
	if err := row.Scan(
		&n.ID, &n.NodeID, &n.Username, &gpuRaw, &n.TaskType, &n.Note, &n.AllowRequest,
		&n.StartsAt, &n.ExpiresAt, &n.Status, &n.CreatedAt, &n.UpdatedAt,
	); err != nil {
		return NodeGPUNotice{}, err
	}
	n.GPUIndices = decodeGPUIndicesJSON(gpuRaw)
	n.StartsAt = inBeijing(n.StartsAt)
	n.ExpiresAt = inBeijing(n.ExpiresAt)
	n.CreatedAt = inBeijing(n.CreatedAt)
	n.UpdatedAt = inBeijing(n.UpdatedAt)
	return n, nil
}

// ListActiveNodeGPUNotices 返回这些节点上仍在有效期内的占卡声明，按节点、发布时间排序。
func (s *Store) ListActiveNodeGPUNotices(ctx context.Context, nodeIDs []string, now time.Time) ([]NodeGPUNotice, error) {
	ids := uniqTrim(nodeIDs)
	if len(ids) == 0 {
		return []NodeGPUNotice{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+nodeGPUNoticeColumns+`
FROM node_gpu_notices
WHERE node_id = ANY($1)
  AND status = 'active'
  AND expires_at > $2
ORDER BY node_id, created_at, id
LIMIT 2000`, pq.Array(ids), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NodeGPUNotice, 0)
	for rows.Next() {
		n, err := scanNodeGPUNotice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetNodeGPUNotice 按 id 读取占卡声明；不存在时返回 sql.ErrNoRows。
func (s *Store) GetNodeGPUNotice(ctx context.Context, id int64) (NodeGPUNotice, error) {
	return scanNodeGPUNotice(s.db.QueryRowContext(ctx, `
SELECT `+nodeGPUNoticeColumns+`
FROM node_gpu_notices
WHERE id=$1`, id))
}

// CreateNodeGPUNotice 在 (username, node_id) 级别的事务锁内统计进行中的声明数并插入新声明。
// check 收到当前进行中的数量（不含本条），返回错误时不插入。
func (s *Store) CreateNodeGPUNotice(ctx context.Context, in NodeGPUNotice, now time.Time, check func(activeCount int) error) (NodeGPUNotice, error) {
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.Username = strings.TrimSpace(in.Username)
	if in.NodeID == "" || in.Username == "" {
		return NodeGPUNotice{}, errors.New("node_id/username 不能为空")
	}
	if !in.ExpiresAt.After(now) {
		return NodeGPUNotice{}, errors.New("expires_at 必须晚于当前时间")
	}
	var out NodeGPUNotice
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		if err := lockWorkspaceKeyTx(ctx, tx, advisoryLockGPUNotice, in.Username+"|"+in.NodeID); err != nil {
			return err
		}
		// 顺带把已到期但仍为 active 的声明落库为 expired。
		if _, err := tx.ExecContext(ctx, `
UPDATE node_gpu_notices
SET status='expired', updated_at=$3
WHERE username=$1 AND node_id=$2 AND status='active' AND expires_at <= $3`, in.Username, in.NodeID, now); err != nil {
			return err
		}
		var active int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM node_gpu_notices
WHERE username=$1 AND node_id=$2 AND status='active' AND expires_at > $3`, in.Username, in.NodeID, now).Scan(&active); err != nil {
			return err
		}
		if check != nil {
			if err := check(active); err != nil {
				return err
			}
		}
		var err error
		out, err = scanNodeGPUNotice(tx.QueryRowContext(ctx, `
INSERT INTO node_gpu_notices(
  node_id, username, gpu_indices_json, task_type, note, allow_request,
  starts_at, expires_at, status, created_at, updated_at
)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active',$7,$7)
RETURNING `+nodeGPUNoticeColumns,
			in.NodeID, in.Username, encodeGPUIndicesJSON(in.GPUIndices), in.TaskType, in.Note, in.AllowRequest,
			now, in.ExpiresAt,
		))
		return err
	})
	if err != nil {
		return NodeGPUNotice{}, err
	}
	return out, nil
}

// UpdateNodeGPUNotice 锁定一条声明并交给 mutate 校验、修改，再写回 status / expires_at。
// 声明不存在时返回 sql.ErrNoRows；mutate 返回错误时不做任何修改。
func (s *Store) UpdateNodeGPUNotice(ctx context.Context, id int64, now time.Time, mutate func(cur *NodeGPUNotice) error) (NodeGPUNotice, error) {
	var out NodeGPUNotice
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanNodeGPUNotice(tx.QueryRowContext(ctx, `
SELECT `+nodeGPUNoticeColumns+`
FROM node_gpu_notices
WHERE id=$1
FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if err := mutate(&cur); err != nil {
			return err
		}
		out, err = scanNodeGPUNotice(tx.QueryRowContext(ctx, `
UPDATE node_gpu_notices
SET status=$2, expires_at=$3, updated_at=$4
WHERE id=$1
RETURNING `+nodeGPUNoticeColumns, id, cur.Status, cur.ExpiresAt, now))
		return err
	})
	if err != nil {
		return NodeGPUNotice{}, err
	}
	return out, nil
}

// ---------- 同节点约卡请求 ----------

const nodeGPURequestColumns = `id, node_id, notice_id, from_username, to_username, gpu_indices_json, duration_hours,
       message, status, reply_message, replied_by, replied_at, created_at`

func scanNodeGPURequest(row interface{ Scan(dest ...any) error }) (NodeGPURequest, error) {
	var r NodeGPURequest
	var noticeID sql.NullInt64
	var gpuRaw string
	var repliedAt sql.NullTime
	if err := row.Scan(
		&r.ID, &r.NodeID, &noticeID, &r.FromUsername, &r.ToUsername, &gpuRaw, &r.DurationHours,
		&r.Message, &r.Status, &r.ReplyMessage, &r.RepliedBy, &repliedAt, &r.CreatedAt,
	); err != nil {
		return NodeGPURequest{}, err
	}
	if noticeID.Valid {
		v := noticeID.Int64
		r.NoticeID = &v
	}
	r.GPUIndices = decodeGPUIndicesJSON(gpuRaw)
	r.RepliedAt = beijingTimePtr(repliedAt)
	r.CreatedAt = inBeijing(r.CreatedAt)
	return r, nil
}

// ListNodeGPURequestsForUser 返回与该用户相关的约卡请求：本人发出的、发给本人的，
// 以及发给 nodeIDs（本人已绑定的节点）全体用户的请求。按创建时间倒序。
func (s *Store) ListNodeGPURequestsForUser(ctx context.Context, username string, nodeIDs []string, limit int) ([]NodeGPURequest, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return []NodeGPURequest{}, nil
	}
	if limit <= 0 || limit > 1000 {
		limit = gpuRequestListLimit
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+nodeGPURequestColumns+`
FROM node_gpu_requests
WHERE from_username = $1
   OR to_username = $1
   OR (to_username = '' AND node_id = ANY($2))
ORDER BY created_at DESC, id DESC
LIMIT $3`, username, pq.Array(uniqTrim(nodeIDs)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NodeGPURequest, 0)
	for rows.Next() {
		r, err := scanNodeGPURequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateNodeGPURequest 在 (from_username, node_id) 级别的事务锁内统计最近一小时发出的请求数并插入新请求。
// check 收到最近一小时内的数量（不含本条），返回错误时不插入。
func (s *Store) CreateNodeGPURequest(ctx context.Context, in NodeGPURequest, now time.Time, check func(recentCount int) error) (NodeGPURequest, error) {
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.FromUsername = strings.TrimSpace(in.FromUsername)
	in.ToUsername = strings.TrimSpace(in.ToUsername)
	if in.NodeID == "" || in.FromUsername == "" {
		return NodeGPURequest{}, errors.New("node_id/from_username 不能为空")
	}
	var noticeID any
	if in.NoticeID != nil && *in.NoticeID > 0 {
		noticeID = *in.NoticeID
	}
	var out NodeGPURequest
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		if err := lockWorkspaceKeyTx(ctx, tx, advisoryLockGPURequest, in.FromUsername+"|"+in.NodeID); err != nil {
			return err
		}
		var recent int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM node_gpu_requests
WHERE from_username=$1 AND node_id=$2 AND created_at > $3`, in.FromUsername, in.NodeID, now.Add(-gpuRequestRateWindow)).Scan(&recent); err != nil {
			return err
		}
		if check != nil {
			if err := check(recent); err != nil {
				return err
			}
		}
		var err error
		out, err = scanNodeGPURequest(tx.QueryRowContext(ctx, `
INSERT INTO node_gpu_requests(
  node_id, notice_id, from_username, to_username, gpu_indices_json, duration_hours, message, status, created_at
)
VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8)
RETURNING `+nodeGPURequestColumns,
			in.NodeID, noticeID, in.FromUsername, in.ToUsername, encodeGPUIndicesJSON(in.GPUIndices),
			in.DurationHours, in.Message, now,
		))
		return err
	})
	if err != nil {
		return NodeGPURequest{}, err
	}
	return out, nil
}

// UpdateNodeGPURequest 锁定一条约卡请求并交给 mutate 校验、修改，再写回状态与回复字段。
// 请求由此变为 accepted 时，在同一事务里写入发起人与接受人在该节点上的互见记录（已存在则保持原记录）；
// 写入失败则整体回滚，请求仍为待处理。请求不存在时返回 sql.ErrNoRows；mutate 返回错误时不做任何修改。
func (s *Store) UpdateNodeGPURequest(ctx context.Context, id int64, now time.Time, mutate func(cur *NodeGPURequest) error) (NodeGPURequest, error) {
	var out NodeGPURequest
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanNodeGPURequest(tx.QueryRowContext(ctx, `
SELECT `+nodeGPURequestColumns+`
FROM node_gpu_requests
WHERE id=$1
FOR UPDATE`, id))
		if err != nil {
			return err
		}
		prevStatus := cur.Status
		if err := mutate(&cur); err != nil {
			return err
		}
		var repliedAt any
		if cur.RepliedAt != nil {
			repliedAt = *cur.RepliedAt
		}
		out, err = scanNodeGPURequest(tx.QueryRowContext(ctx, `
UPDATE node_gpu_requests
SET status=$2, reply_message=$3, replied_by=$4, replied_at=$5
WHERE id=$1
RETURNING `+nodeGPURequestColumns, id, cur.Status, cur.ReplyMessage, cur.RepliedBy, repliedAt))
		if err != nil {
			return err
		}
		if prevStatus == gpuRequestStatusAccepted {
			return nil
		}
		if contact, ok := gpuRequestPeerContact(out); ok {
			return insertNodePeerContactTx(ctx, tx, contact, now)
		}
		return nil
	})
	if err != nil {
		return NodeGPURequest{}, err
	}
	return out, nil
}

// ---------- 同节点身份互见 ----------

// insertNodePeerContactTx 写入一条互见记录；(node_id, user_a, user_b) 已存在时保留最早的那条。
func insertNodePeerContactTx(ctx context.Context, tx *sql.Tx, c NodePeerContact, now time.Time) error {
	nodeID := strings.TrimSpace(c.NodeID)
	a, b, ok := canonicalPeerPair(c.UserA, c.UserB)
	if nodeID == "" || !ok {
		return errors.New("互见记录缺少节点或用户")
	}
	var requestID any
	if c.RevealedByRequestID != nil && *c.RevealedByRequestID > 0 {
		requestID = *c.RevealedByRequestID
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO node_peer_contacts(node_id, user_a, user_b, revealed_by_request_id, revealed_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (node_id, user_a, user_b) DO NOTHING`, nodeID, a, b, requestID, now)
	return err
}

// ListNodePeerContacts 返回 username 在这些节点上参与的全部互见记录，按节点、用户排序。
func (s *Store) ListNodePeerContacts(ctx context.Context, username string, nodeIDs []string) ([]NodePeerContact, error) {
	username = strings.TrimSpace(username)
	ids := uniqTrim(nodeIDs)
	if username == "" || len(ids) == 0 {
		return []NodePeerContact{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT node_id, user_a, user_b, revealed_by_request_id, revealed_at
FROM node_peer_contacts
WHERE (user_a = $1 OR user_b = $1)
  AND node_id = ANY($2)
ORDER BY node_id, user_a, user_b
LIMIT 20000`, username, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NodePeerContact, 0)
	for rows.Next() {
		var c NodePeerContact
		var requestID sql.NullInt64
		if err := rows.Scan(&c.NodeID, &c.UserA, &c.UserB, &requestID, &c.RevealedAt); err != nil {
			return nil, err
		}
		if requestID.Valid {
			v := requestID.Int64
			c.RevealedByRequestID = &v
		}
		c.NodeID = strings.TrimSpace(c.NodeID)
		c.RevealedAt = inBeijing(c.RevealedAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// HasNodePeerContact 判断两名用户是否已在该节点上互见身份：(node_id, min, max) 是否存在。
func (s *Store) HasNodePeerContact(ctx context.Context, nodeID string, userA string, userB string) (bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	a, b, ok := canonicalPeerPair(userA, userB)
	if nodeID == "" || !ok {
		return false, nil
	}
	var exists bool
	err := s.db.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM node_peer_contacts WHERE node_id=$1 AND user_a=$2 AND user_b=$3)`, nodeID, a, b).Scan(&exists)
	return exists, err
}

// ---------- 积分申请 ----------

const pointsRequestColumns = `request_id, username, points_type, node_id, requested_amount, approved_amount,
       category, reason, status, reviewed_by, review_note, reviewed_at, created_at`

func scanPointsRequestInto(r *PointsRequest, approved *sql.NullFloat64, reviewedAt *sql.NullTime) []any {
	return []any{
		&r.RequestID, &r.Username, &r.PointsType, &r.NodeID, &r.RequestedAmount, approved,
		&r.Category, &r.Reason, &r.Status, &r.ReviewedBy, &r.ReviewNote, reviewedAt, &r.CreatedAt,
	}
}

func finishPointsRequestScan(r *PointsRequest, approved sql.NullFloat64, reviewedAt sql.NullTime) {
	if approved.Valid {
		v := round4(approved.Float64)
		r.ApprovedAmount = &v
	}
	r.RequestedAmount = round4(r.RequestedAmount)
	r.ReviewedAt = beijingTimePtr(reviewedAt)
	r.CreatedAt = inBeijing(r.CreatedAt)
}

func scanPointsRequest(row interface{ Scan(dest ...any) error }) (PointsRequest, error) {
	var r PointsRequest
	var approved sql.NullFloat64
	var reviewedAt sql.NullTime
	if err := row.Scan(scanPointsRequestInto(&r, &approved, &reviewedAt)...); err != nil {
		return PointsRequest{}, err
	}
	finishPointsRequestScan(&r, approved, reviewedAt)
	return r, nil
}

// ListPointsRequestsByUser 返回用户自己的积分申请，按提交时间倒序。
func (s *Store) ListPointsRequestsByUser(ctx context.Context, username string, limit int) ([]PointsRequest, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return []PointsRequest{}, nil
	}
	if limit <= 0 || limit > 500 {
		limit = pointsRequestUserListLimit
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+pointsRequestColumns+`
FROM points_requests
WHERE username=$1
ORDER BY created_at DESC, request_id DESC
LIMIT $2`, username, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PointsRequest, 0)
	for rows.Next() {
		r, err := scanPointsRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreatePointsRequest 在用户级事务锁内统计待审批申请数并插入新申请；
// check 收到当前待审批数量，返回错误时不插入。部分唯一索引兜底“每人一条待审批”。
func (s *Store) CreatePointsRequest(ctx context.Context, in PointsRequest, now time.Time, check func(pendingCount int) error) (PointsRequest, error) {
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" {
		return PointsRequest{}, errors.New("username 不能为空")
	}
	var out PointsRequest
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		if err := lockWorkspaceKeyTx(ctx, tx, advisoryLockPointsRequest, in.Username); err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM points_requests WHERE username=$1 AND status='pending'`, in.Username).Scan(&pending); err != nil {
			return err
		}
		if check != nil {
			if err := check(pending); err != nil {
				return err
			}
		}
		var err error
		out, err = scanPointsRequest(tx.QueryRowContext(ctx, `
INSERT INTO points_requests(username, points_type, node_id, requested_amount, category, reason, status, created_at)
VALUES($1,$2,$3,$4,$5,$6,'pending',$7)
RETURNING `+pointsRequestColumns,
			in.Username, in.PointsType, strings.TrimSpace(in.NodeID), round4(in.RequestedAmount), in.Category, in.Reason, now,
		))
		return err
	})
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return PointsRequest{}, errPointsRequestPendingExists
		}
		return PointsRequest{}, err
	}
	return out, nil
}

// ListPointsRequestsForReview 返回审批列表（status 为 all 时不过滤），附带申请人姓名、学号、导师与当前余额。
func (s *Store) ListPointsRequestsForReview(ctx context.Context, status string, limit int) ([]PointsRequestReviewItem, error) {
	status = strings.TrimSpace(status)
	if status == "" {
		status = "all"
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT pr.request_id, pr.username, pr.points_type, pr.node_id, pr.requested_amount, pr.approved_amount,
       pr.category, pr.reason, pr.status, pr.reviewed_by, pr.review_note, pr.reviewed_at, pr.created_at,
       COALESCE(NULLIF(TRIM(ua.real_name), ''), NULLIF(TRIM(ap.real_name), ''), '') AS real_name,
       COALESCE(ua.student_id, '') AS student_id,
       COALESCE(ua.advisor, '') AS advisor,
       COALESCE(u.balance, 0)::DOUBLE PRECISION AS general_balance,
       COALESCE(u.carryover_balance, 0)::DOUBLE PRECISION AS carryover_balance,
       COALESCE(u.topup_balance, 0)::DOUBLE PRECISION AS topup_balance,
       COALESCE(nep.balance, 0)::DOUBLE PRECISION AS node_exclusive_balance,
       (ua.username IS NOT NULL
        OR EXISTS(SELECT 1 FROM power_users pu WHERE pu.username = pr.username)
        OR EXISTS(SELECT 1 FROM admin_accounts aa WHERE aa.username = pr.username)) AS account_exists
FROM points_requests pr
LEFT JOIN user_accounts ua ON ua.username = pr.username
LEFT JOIN admin_profiles ap ON ap.username = pr.username
LEFT JOIN users u ON u.username = pr.username
LEFT JOIN user_node_exclusive_points nep
  ON nep.username = pr.username
 AND nep.node_id = pr.node_id
 AND pr.points_type = 'node_exclusive'
WHERE ($1 = 'all' OR pr.status = $1)
ORDER BY pr.created_at DESC, pr.request_id DESC
LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PointsRequestReviewItem, 0)
	for rows.Next() {
		var item PointsRequestReviewItem
		var approved sql.NullFloat64
		var reviewedAt sql.NullTime
		dest := scanPointsRequestInto(&item.PointsRequest, &approved, &reviewedAt)
		dest = append(dest,
			&item.RealName, &item.StudentID, &item.Advisor,
			&item.CurrentGeneralBalance, &item.CurrentCarryoverBalance, &item.CurrentTopupBalance,
			&item.CurrentNodeExclusiveBalance, &item.AccountExists,
		)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		finishPointsRequestScan(&item.PointsRequest, approved, reviewedAt)
		item.CurrentGeneralBalance = round4(item.CurrentGeneralBalance)
		item.CurrentCarryoverBalance = round4(item.CurrentCarryoverBalance)
		item.CurrentTopupBalance = round4(item.CurrentTopupBalance)
		item.CurrentNodeExclusiveBalance = round4(item.CurrentNodeExclusiveBalance)
		item.CurrentUsableBalance = round4(item.CurrentGeneralBalance + item.CurrentCarryoverBalance + item.CurrentTopupBalance)
		out = append(out, item)
	}
	return out, rows.Err()
}

// ReviewPointsRequest 锁定一条积分申请交给 decide 审批（设置状态、审批额度、审批人与备注），
// 写回后若为通过，则在同一事务里按积分类型加分并写入积分记录：
// general → users.balance（points_adjust_plus），node_exclusive → user_node_exclusive_points（points_adjust_node_plus）。
// 申请不存在时返回 sql.ErrNoRows；任何一步失败整体回滚。
func (s *Store) ReviewPointsRequest(ctx context.Context, id int64, now time.Time, decide func(cur *PointsRequest) error, cfg Config) (PointsRequest, error) {
	var out PointsRequest
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanPointsRequest(tx.QueryRowContext(ctx, `
SELECT `+pointsRequestColumns+`
FROM points_requests
WHERE request_id=$1
FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if err := decide(&cur); err != nil {
			return err
		}
		if cur.Status == pointsRequestStatusApproved {
			var exists bool
			if err := tx.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM user_accounts WHERE username=$1)
    OR EXISTS(SELECT 1 FROM power_users WHERE username=$1)
    OR EXISTS(SELECT 1 FROM admin_accounts WHERE username=$1)`, cur.Username).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return errPointsRequestAccountMissing
			}
		}
		var approved any
		if cur.ApprovedAmount != nil {
			approved = round4(*cur.ApprovedAmount)
		}
		var reviewedAt any
		if cur.ReviewedAt != nil {
			reviewedAt = *cur.ReviewedAt
		}
		out, err = scanPointsRequest(tx.QueryRowContext(ctx, `
UPDATE points_requests
SET status=$2, approved_amount=$3, reviewed_by=$4, review_note=$5, reviewed_at=$6
WHERE request_id=$1
RETURNING `+pointsRequestColumns, id, cur.Status, approved, cur.ReviewedBy, cur.ReviewNote, reviewedAt))
		if err != nil {
			return err
		}
		if out.Status != pointsRequestStatusApproved {
			return nil
		}
		plan, err := pointsRequestCreditPlanFor(out)
		if err != nil {
			return err
		}
		creditCtx := withRechargeReason(ctx, plan.Reason)
		if plan.Scope == pointsRequestTypeNodeExclusive {
			_, err = s.AdjustNodeExclusiveBalanceTx(creditCtx, tx, out.Username, plan.NodeID, plan.Amount, plan.Method, out.ReviewedBy, cfg)
			return err
		}
		_, err = s.AdjustUserPointsScopeTx(creditCtx, tx, out.Username, "general", plan.Amount, plan.Method, now, cfg)
		return err
	})
	if err != nil {
		return PointsRequest{}, err
	}
	return out, nil
}

// ---------- 账号删除 / 改名时的同步 ----------

// deleteUserWorkspaceRowsTx 删除平台账号时清理其占卡声明、约卡请求、积分申请与同节点互见记录
// （与 user_requests 的处理一致）。互见记录随之删除，同名的新账号不会继承旧账号的互见关系。
func deleteUserWorkspaceRowsTx(ctx context.Context, tx *sql.Tx, username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil
	}
	for _, stmt := range []string{
		`DELETE FROM node_gpu_notices WHERE username=$1`,
		`DELETE FROM node_gpu_requests WHERE from_username=$1 OR to_username=$1`,
		`DELETE FROM points_requests WHERE username=$1`,
		`DELETE FROM node_peer_contacts WHERE user_a=$1 OR user_b=$1`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, username); err != nil {
			return err
		}
	}
	return nil
}

// renameUserWorkspaceRowsTx 在用户名变更的事务里同步四张表上的用户名，
// 避免待审批的积分申请在通过时给旧用户名加分、改名后互见关系丢失。
func renameUserWorkspaceRowsTx(ctx context.Context, tx *sql.Tx, oldUsername string, newUsername string) error {
	oldUsername = strings.TrimSpace(oldUsername)
	newUsername = strings.TrimSpace(newUsername)
	if oldUsername == "" || newUsername == "" || oldUsername == newUsername {
		return nil
	}
	for _, stmt := range []string{
		`UPDATE node_gpu_notices SET username=$2 WHERE username=$1`,
		`UPDATE node_gpu_requests SET from_username=$2 WHERE from_username=$1`,
		`UPDATE node_gpu_requests SET to_username=$2 WHERE to_username=$1`,
		`UPDATE node_gpu_requests SET replied_by=$2 WHERE replied_by=$1`,
		`UPDATE points_requests SET username=$2 WHERE username=$1`,
		// 互见记录：新用户名的字节序可能跨过对方（原来是 user_a，改名后应是 user_b），直接 UPDATE 会违反
		// CHECK (user_a < user_b)。因此按新用户名重新排好顺序插入（与新用户名已有的记录重复时保留已有的），
		// 下一步再删除旧用户名的行。对方恰好就是新用户名的行没有意义，直接丢弃。
		`INSERT INTO node_peer_contacts(node_id, user_a, user_b, revealed_by_request_id, revealed_at)
SELECT node_id,
       LEAST(peer, $2::text COLLATE "C"),
       GREATEST(peer, $2::text COLLATE "C"),
       revealed_by_request_id,
       revealed_at
FROM (
  SELECT node_id,
         CASE WHEN user_a = $1 THEN user_b ELSE user_a END AS peer,
         revealed_by_request_id,
         revealed_at
  FROM node_peer_contacts
  WHERE user_a = $1 OR user_b = $1
) old_contacts
WHERE peer <> $2
ON CONFLICT (node_id, user_a, user_b) DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, oldUsername, newUsername); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM node_peer_contacts WHERE user_a=$1 OR user_b=$1`, oldUsername)
	return err
}

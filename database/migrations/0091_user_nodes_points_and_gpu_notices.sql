-- 0091_user_nodes_points_and_gpu_notices.sql：用户侧节点看板的占卡声明、同节点约卡请求与积分申请
--
-- 1) node_gpu_notices：用户在自己已绑定的节点上声明正在占用的 GPU（占卡声明）。
--    status 取 active / released / expired。到期后仍为 active 的行在读取时按 expires_at 视为已过期，
--    该用户在同一节点再次发布声明时，控制器会把这些行改为 expired。
-- 2) node_gpu_requests：同节点用户之间的约卡 / 借卡提醒。to_username 为空表示发给该节点上的所有用户；
--    notice_id 指向被回应的占卡声明（可为空，不做外键约束，声明删除后请求记录保留）。
-- 3) points_requests：用户提交的积分申请。审批通过时控制器在同一事务里自动加分并写入积分记录
--    （general → points_adjust_plus，node_exclusive → points_adjust_node_plus）。
--    每个用户同一时间只能有一条待审批申请，由部分唯一索引兜底。
-- 4) 账号删除时控制器删除该用户的三类记录；用户名变更时在同一事务里同步改名。

CREATE TABLE IF NOT EXISTS node_gpu_notices (
    id BIGSERIAL PRIMARY KEY,
    node_id TEXT NOT NULL,
    username TEXT NOT NULL,
    gpu_indices_json TEXT NOT NULL DEFAULT '[]',
    task_type TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    allow_request BOOLEAN NOT NULL DEFAULT TRUE,
    starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT node_gpu_notices_status_check
        CHECK (status IN ('active', 'released', 'expired'))
);

CREATE INDEX IF NOT EXISTS idx_node_gpu_notices_node_status_expires
ON node_gpu_notices(node_id, status, expires_at);

CREATE INDEX IF NOT EXISTS idx_node_gpu_notices_username_status
ON node_gpu_notices(username, status);

CREATE TABLE IF NOT EXISTS node_gpu_requests (
    id BIGSERIAL PRIMARY KEY,
    node_id TEXT NOT NULL,
    notice_id BIGINT,
    from_username TEXT NOT NULL,
    to_username TEXT NOT NULL DEFAULT '',
    gpu_indices_json TEXT NOT NULL DEFAULT '[]',
    duration_hours DOUBLE PRECISION NOT NULL DEFAULT 2,
    message TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    reply_message TEXT NOT NULL DEFAULT '',
    replied_by TEXT NOT NULL DEFAULT '',
    replied_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT node_gpu_requests_status_check
        CHECK (status IN ('pending', 'accepted', 'declined', 'cancelled'))
);

CREATE INDEX IF NOT EXISTS idx_node_gpu_requests_node_status_created
ON node_gpu_requests(node_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_node_gpu_requests_from_created
ON node_gpu_requests(from_username, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_node_gpu_requests_to_status
ON node_gpu_requests(to_username, status);

CREATE TABLE IF NOT EXISTS points_requests (
    request_id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    points_type TEXT NOT NULL DEFAULT 'general',
    node_id TEXT NOT NULL DEFAULT '',
    requested_amount DOUBLE PRECISION NOT NULL CHECK (requested_amount > 0),
    approved_amount DOUBLE PRECISION,
    category TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    reviewed_by TEXT NOT NULL DEFAULT '',
    review_note TEXT NOT NULL DEFAULT '',
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT points_requests_points_type_check
        CHECK (points_type IN ('general', 'node_exclusive')),
    CONSTRAINT points_requests_status_check
        CHECK (status IN ('pending', 'approved', 'rejected')),
    CONSTRAINT points_requests_approved_amount_check
        CHECK (approved_amount IS NULL OR approved_amount > 0)
);

CREATE INDEX IF NOT EXISTS idx_points_requests_username_status_created
ON points_requests(username, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_points_requests_status_created
ON points_requests(status, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_points_requests_one_pending_per_user
ON points_requests(username)
WHERE status = 'pending';

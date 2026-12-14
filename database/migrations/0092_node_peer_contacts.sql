-- 0092_node_peer_contacts.sql：同节点用户之间的身份互见记录
--
-- 同节点的占卡声明与约卡请求默认双向匿名：控制器在序列化时把没有互见记录的对方用户名置空，
-- 显示名换成“同节点匿名成员”“同节点匿名同学”“用卡声明发布者（匿名）”等占位名，真实姓名不出现在响应里；
-- “我的节点”看板的同节点用户列表也只列出已互见的同学。
-- 一条约卡请求被接受时，控制器在同一事务里为（节点, 发起人, 接受人）写入一行，此后两人在该节点上
-- 互相可见用户名与姓名。互见只对这一个节点生效，在其他节点上仍互相匿名；拒绝与撤回不写入。
--
-- 每对用户在每个节点上只有一行：user_a 为按字节序较小的用户名，user_b 为较大的用户名（CHECK 保证）。
-- 两列使用 "C" 排序规则，数据库里的大小比较与控制器（Go 按字节比较字符串）一致，
-- 不受库默认 locale 影响（例如 en_US.UTF-8 下 'a_c' < 'ab' 为假，按字节比较为真）。
-- revealed_by_request_id 记录首次触发互见的约卡请求（不做外键，请求删除后互见记录保留）。
-- 账号删除时控制器删除该用户的互见记录；用户名变更时在同一事务里改名，并重新按字节序排列 user_a / user_b。
--
-- 迁移前已被接受的约卡请求视为双方已经互见，按同样的规则补写（每对用户每个节点取最早的一条）。

CREATE TABLE IF NOT EXISTS node_peer_contacts (
    node_id TEXT NOT NULL,
    user_a TEXT COLLATE "C" NOT NULL,
    user_b TEXT COLLATE "C" NOT NULL,
    revealed_by_request_id BIGINT,
    revealed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (node_id, user_a, user_b),
    CONSTRAINT node_peer_contacts_user_order_check
        CHECK (user_a < user_b)
);

CREATE INDEX IF NOT EXISTS idx_node_peer_contacts_user_a
ON node_peer_contacts(user_a, node_id);

CREATE INDEX IF NOT EXISTS idx_node_peer_contacts_user_b
ON node_peer_contacts(user_b, node_id);

INSERT INTO node_peer_contacts(node_id, user_a, user_b, revealed_by_request_id, revealed_at)
SELECT DISTINCT ON (p.node_id, p.user_a, p.user_b)
       p.node_id, p.user_a, p.user_b, p.id, p.revealed_at
FROM (
    SELECT r.node_id,
           LEAST(r.from_username COLLATE "C", r.replied_by COLLATE "C") AS user_a,
           GREATEST(r.from_username COLLATE "C", r.replied_by COLLATE "C") AS user_b,
           r.id,
           COALESCE(r.replied_at, r.created_at) AS revealed_at
    FROM node_gpu_requests r
    WHERE r.status = 'accepted'
      AND r.node_id <> ''
      AND r.from_username <> ''
      AND r.replied_by <> ''
      AND r.from_username <> r.replied_by
) p
ORDER BY p.node_id, p.user_a, p.user_b, p.revealed_at, p.id
ON CONFLICT (node_id, user_a, user_b) DO NOTHING;

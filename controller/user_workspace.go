package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

// 用户侧“我的节点”实时看板、同节点占卡声明 / 约卡提醒，以及积分申请与审批。
//
// 隐私边界：普通用户只能看到自己已绑定节点的聚合指标（CPU / 内存 / 磁盘 / 逐 GPU 利用率）。
// 节点 IP / MAC、机柜、系统与内核版本、Agent 版本、安全事件、SSH 在线名单、其他用户的进程命令行与 PID、
// 邮箱 / 电话 / 学号一律不返回。
//
// 同节点协作默认双向匿名：占卡声明、约卡请求里的其他用户只有在该节点上与本人互见身份后
// （node_peer_contacts，约卡请求被接受时写入），才返回用户名与姓名；否则用户名置空、显示名换成占位名。
// 看板的同节点用户列表也只列出已互见的同学。脱敏在 decorateGPUNotice / decorateGPURequest 里完成，
// 它们是这些对象进入响应前的唯一出口，不依赖前端隐藏。

const (
	gpuNoticeStatusActive   = "active"
	gpuNoticeStatusReleased = "released"
	gpuNoticeStatusExpired  = "expired"

	gpuRequestStatusPending   = "pending"
	gpuRequestStatusAccepted  = "accepted"
	gpuRequestStatusDeclined  = "declined"
	gpuRequestStatusCancelled = "cancelled"

	pointsRequestStatusPending  = "pending"
	pointsRequestStatusApproved = "approved"
	pointsRequestStatusRejected = "rejected"

	pointsRequestTypeGeneral       = "general"
	pointsRequestTypeNodeExclusive = "node_exclusive"
)

// 未互见身份时代替对方用户名与姓名的占位名。所有匿名对象共用同一组固定文案，
// 不带任何可跨声明 / 跨节点关联到同一用户的编号。
const (
	anonymousNodeMemberName  = "同节点匿名成员"     // 看板上他人的占卡声明、处理了请求的人
	anonymousRequesterName   = "同节点匿名同学"     // 收到的约卡请求的发起人
	anonymousNoticeOwnerName = "用卡声明发布者（匿名）" // 针对占卡声明发出的请求的目标
	broadcastTargetName      = "同节点广播"       // 广播请求的目标
)

const (
	gpuNoticeMinHours         = 0.5
	gpuNoticeMaxHours         = 168.0
	gpuNoticeExtendMinHours   = 0.5
	gpuNoticeExtendMaxHours   = 72.0
	gpuNoticeMaxActivePerNode = 3
	gpuNoticeTaskTypeMaxRunes = 40
	gpuNoticeNoteMaxRunes     = 200

	gpuRequestMinHours        = 0.5
	gpuRequestMaxHours        = 168.0
	gpuRequestDefaultHours    = 2.0
	gpuRequestMaxPerWindow    = 3
	gpuRequestRateWindow      = time.Hour
	gpuRequestMessageMaxRunes = 200
	gpuRequestListLimit       = 100

	gpuIndexMax        = 255
	gpuIndicesMaxCount = 64
	// GPU 空闲判定：没有计算进程，且显存占用低于 5%（显存总量未知时只看进程数）。
	gpuIdleMemoryRatio = 0.05

	pointsRequestMinAmount          = 1.0
	pointsRequestMaxAmount          = 100000.0
	pointsRequestReasonMaxRunes     = 400
	pointsRequestCategoryMaxRunes   = 40
	pointsRequestReviewNoteMaxRunes = 400
	pointsRequestUserListLimit      = 50
	pointsRequestReviewListDefault  = 200
	pointsRequestReviewListMax      = 1000
)

// ---------- 数据结构（即接口 JSON） ----------

// NodeGPUNotice 是一条占卡声明。display_name / is_mine / identity_revealed / remaining_minutes
// 由处理器按当前用户填写；identity_revealed=false 时 username 为空、display_name 为占位名。
type NodeGPUNotice struct {
	ID               int64     `json:"id"`
	NodeID           string    `json:"node_id"`
	Username         string    `json:"username"`
	DisplayName      string    `json:"display_name"`
	GPUIndices       []int     `json:"gpu_indices"`
	TaskType         string    `json:"task_type"`
	Note             string    `json:"note"`
	AllowRequest     bool      `json:"allow_request"`
	StartsAt         time.Time `json:"starts_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Status           string    `json:"status"`
	IsMine           bool      `json:"is_mine"`
	IdentityRevealed bool      `json:"identity_revealed"`
	RemainingMinutes int       `json:"remaining_minutes"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// NodeGPURequest 是一条同节点约卡 / 借卡请求。存储层里 to_username 为空表示发给该节点上的所有用户；
// 响应里未互见身份的用户名会被置空（is_broadcast 按脱敏前的目标计算），identity_revealed 表示
// 当前用户是否已知道这条请求的对方是谁。
type NodeGPURequest struct {
	ID                   int64      `json:"id"`
	NodeID               string     `json:"node_id"`
	NoticeID             *int64     `json:"notice_id"`
	FromUsername         string     `json:"from_username"`
	FromDisplayName      string     `json:"from_display_name"`
	ToUsername           string     `json:"to_username"`
	ToDisplayName        string     `json:"to_display_name"`
	IsBroadcast          bool       `json:"is_broadcast"`
	GPUIndices           []int      `json:"gpu_indices"`
	DurationHours        float64    `json:"duration_hours"`
	Message              string     `json:"message"`
	Status               string     `json:"status"`
	ReplyMessage         string     `json:"reply_message"`
	RepliedBy            string     `json:"replied_by"`
	RepliedByDisplayName string     `json:"replied_by_display_name"`
	RepliedAt            *time.Time `json:"replied_at"`
	CreatedAt            time.Time  `json:"created_at"`
	IsOutgoing           bool       `json:"is_outgoing"`
	CanRespond           bool       `json:"can_respond"`
	CanCancel            bool       `json:"can_cancel"`
	IdentityRevealed     bool       `json:"identity_revealed"`
}

// NodePeerContact 是 node_peer_contacts 的一行：两名用户在该节点上已互见身份。
// UserA < UserB（按字节序），见 canonicalPeerPair。
type NodePeerContact struct {
	NodeID              string
	UserA               string
	UserB               string
	RevealedByRequestID *int64
	RevealedAt          time.Time
}

// PointsRequest 是一条积分申请。approved_amount / reviewed_at 在审批前为 null。
type PointsRequest struct {
	RequestID       int64      `json:"request_id"`
	Username        string     `json:"username"`
	PointsType      string     `json:"points_type"`
	NodeID          string     `json:"node_id"`
	RequestedAmount float64    `json:"requested_amount"`
	ApprovedAmount  *float64   `json:"approved_amount"`
	Category        string     `json:"category"`
	Reason          string     `json:"reason"`
	Status          string     `json:"status"`
	ReviewedBy      string     `json:"reviewed_by"`
	ReviewNote      string     `json:"review_note"`
	ReviewedAt      *time.Time `json:"reviewed_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

// PointsRequestReviewItem 是审批列表的一行：申请本身加上审批人需要的申请人信息与当前余额。
type PointsRequestReviewItem struct {
	PointsRequest
	RealName                    string  `json:"real_name"`
	StudentID                   string  `json:"student_id"`
	Advisor                     string  `json:"advisor"`
	CurrentGeneralBalance       float64 `json:"current_general_balance"`
	CurrentCarryoverBalance     float64 `json:"current_carryover_balance"`
	CurrentTopupBalance         float64 `json:"current_topup_balance"`
	CurrentUsableBalance        float64 `json:"current_usable_balance"`
	CurrentNodeExclusiveBalance float64 `json:"current_node_exclusive_balance"`
	AccountExists               bool    `json:"account_exists"`
}

// UserLiveNode 是“我的节点”看板上的一个节点（只含隐私安全的聚合信息）。
type UserLiveNode struct {
	NodeID                         string              `json:"node_id"`
	LocalUsername                  string              `json:"local_username"`
	LocalUsernames                 []string            `json:"local_usernames"`
	Online                         bool                `json:"online"`
	LastHeartbeatAt                *time.Time          `json:"last_heartbeat_at"`
	CPUModel                       string              `json:"cpu_model"`
	CPUCount                       int                 `json:"cpu_count"`
	GPUModel                       string              `json:"gpu_model"`
	GPUCount                       int                 `json:"gpu_count"`
	CPUPercentSum                  float64             `json:"cpu_percent_sum"`
	HostCPUPercent                 float64             `json:"host_cpu_percent"`
	MemoryUsedMB                   float64             `json:"memory_used_mb"`
	MemoryTotalMB                  float64             `json:"memory_total_mb"`
	MetricsAvailable               bool                `json:"metrics_available"`
	MetricsFresh                   bool                `json:"metrics_fresh"`
	MetricsReportAt                *time.Time          `json:"metrics_report_at"`
	DiskMounts                     []UserLiveDiskMount `json:"disk_mounts"`
	BillingEnabled                 bool                `json:"billing_enabled"`
	EffectiveGPUPricePerMinute     float64             `json:"effective_gpu_price_per_minute"`
	EffectiveCPUPricePerCoreMinute float64             `json:"effective_cpu_price_per_core_minute"`
	HomeQuotaMountpoint            string              `json:"home_quota_mountpoint"`
	HomeQuotaUsedMB                *float64            `json:"home_quota_used_mb"`
	HomeQuotaSoftMB                *float64            `json:"home_quota_soft_mb"`
	HomeQuotaHardMB                *float64            `json:"home_quota_hard_mb"`
	SSHHost                        string              `json:"ssh_host"`
	GPUVisibilityRestricted        bool                `json:"gpu_visibility_restricted"`
	IdleGPUCount                   int                 `json:"idle_gpu_count"`
	GPUs                           []UserLiveGPU       `json:"gpus"`
	Notices                        []NodeGPUNotice     `json:"notices"`
	Peers                          []UserLivePeer      `json:"peers"`
}

type UserLiveDiskMount struct {
	Mountpoint  string  `json:"mountpoint"`
	UsedGB      float64 `json:"used_gb"`
	TotalGB     float64 `json:"total_gb"`
	UsedPercent float64 `json:"used_percent"`
}

type UserLiveGPU struct {
	Index              int     `json:"index"`
	Name               string  `json:"name"`
	UtilizationPercent float64 `json:"utilization_percent"`
	MemoryUsedMB       float64 `json:"memory_used_mb"`
	MemoryTotalMB      float64 `json:"memory_total_mb"`
	TemperatureC       float64 `json:"temperature_c"`
	ComputeProcesses   int     `json:"compute_processes"`
	Idle               bool    `json:"idle"`
	ExclusiveMine      bool    `json:"exclusive_mine"`
	ExclusiveOther     bool    `json:"exclusive_other"`
}

type UserLivePeer struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

// ---------- 业务错误 ----------

// workspaceError 携带 HTTP 状态码与稳定的 reason 代码，处理器统一用 writeWorkspaceError 输出。
type workspaceError struct {
	Status int
	Reason string
	Msg    string
}

func (e *workspaceError) Error() string { return e.Msg }

func newWorkspaceError(status int, reason string, msg string) *workspaceError {
	return &workspaceError{Status: status, Reason: reason, Msg: msg}
}

func workspaceBadRequest(reason string, msg string) *workspaceError {
	return newWorkspaceError(http.StatusBadRequest, reason, msg)
}

var (
	errUserNodeNotMapped           = newWorkspaceError(http.StatusForbidden, "node_not_mapped", "你没有绑定该节点的账号，不能在该节点上操作")
	errGPUNoticeLimitReached       = newWorkspaceError(http.StatusConflict, "gpu_notice_limit_reached", fmt.Sprintf("每个节点最多同时保留 %d 条进行中的占卡声明，请先释放或等待到期", gpuNoticeMaxActivePerNode))
	errGPUNoticeNotOwner           = newWorkspaceError(http.StatusForbidden, "gpu_notice_not_owner", "只能操作自己发布的占卡声明")
	errGPUNoticeNotActive          = newWorkspaceError(http.StatusConflict, "gpu_notice_not_active", "该占卡声明已释放或已过期")
	errGPUNoticeExtendCapped       = newWorkspaceError(http.StatusConflict, "gpu_notice_extend_capped", fmt.Sprintf("占卡声明最长只能保留到当前时间之后 %.0f 小时，无法继续延长", gpuNoticeMaxHours))
	errGPURequestRateLimited       = newWorkspaceError(http.StatusTooManyRequests, "gpu_request_rate_limited", fmt.Sprintf("同一节点每小时最多发起 %d 次约卡请求，请稍后再试", gpuRequestMaxPerWindow))
	errGPURequestNotAllowed        = newWorkspaceError(http.StatusForbidden, "gpu_request_not_allowed", "你不能对这条约卡请求执行该操作")
	errGPURequestNotPending        = newWorkspaceError(http.StatusConflict, "gpu_request_not_pending", "该约卡请求已处理，不能重复操作")
	errGPUNoticeClosedForRequests  = newWorkspaceError(http.StatusConflict, "gpu_notice_not_accepting_requests", "对方的这条占卡声明未开放约卡请求")
	errGPUPeerNotRevealed          = newWorkspaceError(http.StatusForbidden, "gpu_peer_not_revealed", "尚未与该同学建立沟通，请先通过广播或针对用卡声明发起匿名约卡")
	errPointsRequestPendingExists  = newWorkspaceError(http.StatusConflict, "points_request_pending_exists", "你已有一条待审批的积分申请，请等待审批结果后再提交")
	errPointsRequestNotPending     = newWorkspaceError(http.StatusConflict, "points_request_not_pending", "该积分申请已处理，不能重复审批")
	errPointsRequestSelfReview     = newWorkspaceError(http.StatusForbidden, "points_request_self_review", "不能审批自己提交的积分申请")
	errPointsRequestAccountMissing = newWorkspaceError(http.StatusConflict, "points_request_account_missing", "申请人的平台账号已不存在，无法加分")
)

// writeWorkspaceError：业务错误按其状态码输出；sql.ErrNoRows 视为 404；其余为 500。
func writeWorkspaceError(c *gin.Context, err error, notFoundMsg string) {
	var we *workspaceError
	switch {
	case errors.As(err, &we):
		c.JSON(we.Status, gin.H{"error": we.Msg, "reason": we.Reason})
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": notFoundMsg, "reason": "not_found"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

// ---------- 纯函数：文本、GPU 序号、时长 ----------

// clipWorkspaceText 去掉首尾空白与 NUL 字符，并按字符（rune）截断到 maxRunes。
func clipWorkspaceText(raw string, maxRunes int) string {
	v := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if maxRunes <= 0 || utf8.RuneCountInString(v) <= maxRunes {
		return v
	}
	return strings.TrimSpace(string([]rune(v)[:maxRunes]))
}

// normalizeGPUIndexList 去重、升序，并校验 GPU 序号范围（0..255，最多 64 个）。
func normalizeGPUIndexList(raw []int) ([]int, error) {
	seen := make(map[int]struct{}, len(raw))
	out := make([]int, 0, len(raw))
	for _, idx := range raw {
		if idx < 0 || idx > gpuIndexMax {
			return nil, workspaceBadRequest("invalid_gpu_indices", fmt.Sprintf("GPU 序号不合法：%d", idx))
		}
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		out = append(out, idx)
	}
	if len(out) > gpuIndicesMaxCount {
		return nil, workspaceBadRequest("invalid_gpu_indices", fmt.Sprintf("一次最多选择 %d 块 GPU", gpuIndicesMaxCount))
	}
	sort.Ints(out)
	return out, nil
}

func encodeGPUIndicesJSON(idxs []int) string {
	clean, err := normalizeGPUIndexList(idxs)
	if err != nil || len(clean) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// decodeGPUIndicesJSON 宽松解析数据库里的 GPU 序号列表：格式错误返回空列表，越界值丢弃。
func decodeGPUIndicesJSON(raw string) []int {
	var idxs []int
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &idxs); err != nil {
		return []int{}
	}
	seen := make(map[int]struct{}, len(idxs))
	out := make([]int, 0, len(idxs))
	for _, idx := range idxs {
		if idx < 0 || idx > gpuIndexMax {
			continue
		}
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

func isSubsetOfInts(sub []int, set []int) bool {
	allowed := make(map[int]struct{}, len(set))
	for _, v := range set {
		allowed[v] = struct{}{}
	}
	for _, v := range sub {
		if _, ok := allowed[v]; !ok {
			return false
		}
	}
	return true
}

func validWorkspaceHours(v float64, min float64, max float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= min && v <= max
}

func workspaceHoursDuration(h float64) time.Duration {
	return time.Duration(math.Round(h * float64(time.Hour)))
}

// formatUserDisplayName：有真实姓名且与用户名不同时显示为 "username (real_name)"，否则只显示用户名。
func formatUserDisplayName(username string, realName string) string {
	username = strings.TrimSpace(username)
	realName = strings.TrimSpace(realName)
	if username == "" {
		return ""
	}
	if realName == "" || realName == username {
		return username
	}
	return username + " (" + realName + ")"
}

func roundWorkspace(v float64, digits int) float64 {
	p := math.Pow10(digits)
	return math.Round(v*p) / p
}

// ---------- 纯函数：实时看板 ----------

// gpuDeviceIdle：没有计算进程，且显存总量未知或占用低于 5%。
func gpuDeviceIdle(computeProcesses int, memoryUsedMB float64, memoryTotalMB float64) bool {
	if computeProcesses > 0 {
		return false
	}
	if memoryTotalMB <= 0 {
		return true
	}
	return memoryUsedMB/memoryTotalMB < gpuIdleMemoryRatio
}

// gpuVisibilityScope 汇总一个平台用户在某节点上（可能有多个本地账号）能看到的 GPU。
// Restricted=false 表示不受限；否则只有 Allowed 中的 GPU 可见（可能为空，即完全不可见）。
type gpuVisibilityScope struct {
	Restricted bool
	Allowed    map[int]bool
}

func (v gpuVisibilityScope) allows(idx int) bool {
	return !v.Restricted || v.Allowed[idx]
}

// mergeGPUVisibilityPolicies 按本地账号合并可见性策略：任意一个账号没有策略（nil）即不受限；
// deny_all 的账号不贡献可见 GPU；其余账号的允许列表取并集。
func mergeGPUVisibilityPolicies(policies []*NodeUserGPUVisibility) gpuVisibilityScope {
	if len(policies) == 0 {
		return gpuVisibilityScope{}
	}
	allowed := map[int]bool{}
	for _, p := range policies {
		if p == nil {
			return gpuVisibilityScope{}
		}
		if p.DenyAll {
			continue
		}
		for _, idx := range p.GPUIndices {
			allowed[idx] = true
		}
	}
	return gpuVisibilityScope{Restricted: true, Allowed: allowed}
}

// exclusiveGPUSets 把独享 GPU 分配拆成“分给我（任一本地账号）”与“分给其他账号”两组。
func exclusiveGPUSets(assignments []NodeExclusiveGPUAssignment, myLocalUsernames []string) (mine map[int]bool, other map[int]bool) {
	mine = map[int]bool{}
	other = map[int]bool{}
	myLocal := make(map[string]bool, len(myLocalUsernames))
	for _, u := range myLocalUsernames {
		myLocal[strings.TrimSpace(u)] = true
	}
	for _, a := range assignments {
		owner := strings.TrimSpace(a.LocalUsername)
		if owner == "" {
			continue
		}
		for _, idx := range a.GPUIndices {
			if myLocal[owner] {
				mine[idx] = true
			} else {
				other[idx] = true
			}
		}
	}
	return mine, other
}

// userNodeRuntime 是构建看板、校验 GPU 序号所需的节点数据（由存储层读取）。
type userNodeRuntime struct {
	Status        NodeStatus
	StatusKnown   bool
	Monitor       NodeMonitorStatus
	MonitorKnown  bool
	Snapshot      NodeRuntimeSnapshot
	SnapshotKnown bool
	Visibility    []*NodeUserGPUVisibility // 与本地账号一一对应；nil 表示该账号没有可见性策略
	Exclusive     []NodeExclusiveGPUAssignment
}

// nodeOnline 与管理端状态页一致：最近心跳在 max(5 分钟, 3 × 上报间隔) 内。
func (rt userNodeRuntime) nodeOnline(now time.Time) bool {
	return rt.StatusKnown && powerRackNodeOnline(rt.Status, now)
}

// metricsFresh：节点在线，且整机 / GPU 指标本身也在同样的心跳超时内。
func (rt userNodeRuntime) metricsFresh(now time.Time) bool {
	if !rt.nodeOnline(now) || !rt.MonitorKnown || !rt.Monitor.MonitorMetricsAvailable {
		return false
	}
	return powerRackNodeOnline(NodeStatus{LastSeenAt: rt.Monitor.ReportTS, IntervalSeconds: rt.Status.IntervalSeconds}, now)
}

// nodeGPUScope 是一个用户在某节点上可用 GPU 的判定依据。
type nodeGPUScope struct {
	KnownCount     int
	Visibility     gpuVisibilityScope
	ExclusiveMine  map[int]bool
	ExclusiveOther map[int]bool
}

func buildNodeGPUScope(rt userNodeRuntime, localUsernames []string) nodeGPUScope {
	known := 0
	if rt.StatusKnown && rt.Status.GPUCount > 0 {
		known = rt.Status.GPUCount
	}
	if rt.MonitorKnown {
		for _, d := range rt.Monitor.GPUDevices {
			if int(d.Index)+1 > known {
				known = int(d.Index) + 1
			}
		}
	}
	sc := nodeGPUScope{KnownCount: known, Visibility: mergeGPUVisibilityPolicies(rt.Visibility)}
	exclusive := rt.Exclusive
	if rt.StatusKnown && !rt.Status.SSHExclusiveEnabled {
		exclusive = nil
	}
	sc.ExclusiveMine, sc.ExclusiveOther = exclusiveGPUSets(exclusive, localUsernames)
	return sc
}

func (sc nodeGPUScope) checkIndices(idxs []int, forNotice bool) error {
	if len(idxs) == 0 {
		return nil
	}
	if sc.KnownCount <= 0 {
		return workspaceBadRequest("node_gpu_unknown", "该节点还没有上报 GPU 信息，暂时不能选择 GPU")
	}
	for _, idx := range idxs {
		if idx >= sc.KnownCount {
			return workspaceBadRequest("invalid_gpu_indices", fmt.Sprintf("GPU %d 不存在（该节点共 %d 块 GPU）", idx, sc.KnownCount))
		}
		if !sc.Visibility.allows(idx) {
			return workspaceBadRequest("gpu_not_visible", fmt.Sprintf("GPU %d 对你不可见", idx))
		}
		if forNotice && sc.ExclusiveOther[idx] && !sc.ExclusiveMine[idx] {
			return workspaceBadRequest("gpu_exclusive_other", fmt.Sprintf("GPU %d 已独享分配给其他用户", idx))
		}
	}
	return nil
}

// userLiveDiskMounts 只输出容量大于 0 的挂载点；/home 与根分区是同一文件系统时不重复列出。
func userLiveDiskMounts(n NodeStatus) []UserLiveDiskMount {
	out := make([]UserLiveDiskMount, 0, 3)
	add := func(mountpoint string, totalGB float64, usedGB float64) {
		total := finiteNonNegative(totalGB)
		used := finiteNonNegative(usedGB)
		if total <= 0 {
			return
		}
		if used > total {
			used = total
		}
		out = append(out, UserLiveDiskMount{
			Mountpoint:  mountpoint,
			UsedGB:      roundWorkspace(used, 2),
			TotalGB:     roundWorkspace(total, 2),
			UsedPercent: roundWorkspace(used/total*100, 1),
		})
	}
	add("/", n.DiskTotalGB, n.DiskUsedGB)
	sameAsRoot := math.Abs(n.HomeTotalGB-n.DiskTotalGB) < 0.01 && math.Abs(n.HomeUsedGB-n.DiskUsedGB) < 0.01
	if !sameAsRoot {
		add("/home", n.HomeTotalGB, n.HomeUsedGB)
	}
	add("/mnt", n.MntTotalGB, n.MntUsedGB)
	return out
}

type userLiveNodeInput struct {
	NodeID         string
	LocalUsernames []string // 已排序、非空
	Me             string
	Runtime        userNodeRuntime
	Info           *UserMappedNodeInfo
	Notices        []NodeGPUNotice // 该节点上进行中的声明（原始行）
	MappedUsers    []string        // 该节点上已绑定的全部平台用户名（含本人），只用于过滤，不进入响应
	Contacts       map[string]bool // 在该节点上已与本人互见身份的同学
	RealNames      map[string]string
	SSHHost        string
	Now            time.Time
}

// buildUserLiveNode 只从输入里挑出隐私安全的字段，是看板响应的唯一出口。
// 同节点用户只列出已互见身份且仍绑定该节点的同学；他人的占卡声明按 decorateGPUNotice 脱敏。
func buildUserLiveNode(in userLiveNodeInput) UserLiveNode {
	now := in.Now
	rt := in.Runtime
	locals := append([]string(nil), in.LocalUsernames...)
	sort.Strings(locals)
	out := UserLiveNode{
		NodeID:         in.NodeID,
		LocalUsernames: locals,
		DiskMounts:     []UserLiveDiskMount{},
		GPUs:           []UserLiveGPU{},
		Notices:        []NodeGPUNotice{},
		Peers:          []UserLivePeer{},
		SSHHost:        strings.TrimSpace(in.SSHHost),
		BillingEnabled: true,
	}
	if len(locals) > 0 {
		out.LocalUsername = locals[0]
	}
	if rt.StatusKnown {
		st := rt.Status
		out.Online = rt.nodeOnline(now)
		if !st.LastSeenAt.IsZero() {
			ts := st.LastSeenAt
			out.LastHeartbeatAt = &ts
		}
		out.CPUModel = strings.TrimSpace(st.CPUModel)
		out.CPUCount = st.CPUCount
		out.GPUModel = strings.TrimSpace(st.GPUModel)
		out.GPUCount = st.GPUCount
		out.BillingEnabled = st.PointsInterceptEnabled
		out.DiskMounts = userLiveDiskMounts(st)
	}
	if rt.SnapshotKnown {
		out.CPUPercentSum = roundWorkspace(finiteNonNegative(rt.Snapshot.CPUPercentSum), 1)
		out.MemoryUsedMB = roundWorkspace(finiteNonNegative(rt.Snapshot.MemoryMBSum), 1)
	}
	if rt.MonitorKnown {
		ts := rt.Monitor.ReportTS
		if !ts.IsZero() {
			out.MetricsReportAt = &ts
		}
		out.MetricsAvailable = rt.Monitor.MonitorMetricsAvailable
		if rt.Monitor.MonitorMetricsAvailable {
			out.HostCPUPercent = roundWorkspace(monitorPercent(rt.Monitor.HostCPUPercent), 1)
			if rt.Monitor.HostMemoryTotalMB > 0 {
				out.MemoryUsedMB = roundWorkspace(finiteNonNegative(rt.Monitor.HostMemoryUsedMB), 1)
				out.MemoryTotalMB = roundWorkspace(finiteNonNegative(rt.Monitor.HostMemoryTotalMB), 1)
			}
		}
	}
	out.MetricsFresh = rt.metricsFresh(now)
	if in.Info != nil {
		info := in.Info
		if out.CPUModel == "" {
			out.CPUModel = strings.TrimSpace(info.CPUModel)
		}
		if out.CPUCount == 0 {
			out.CPUCount = info.CPUCount
		}
		if out.GPUModel == "" {
			out.GPUModel = strings.TrimSpace(info.GPUModel)
		}
		if out.GPUCount == 0 {
			out.GPUCount = info.GPUCount
		}
		out.BillingEnabled = info.BillingEnabled
		out.EffectiveGPUPricePerMinute = info.EffectiveGPUPricePerMinute
		out.EffectiveCPUPricePerCoreMinute = info.EffectiveCPUPricePerCoreMinute
		out.HomeQuotaMountpoint = strings.TrimSpace(info.HomeQuotaMountpoint)
		out.HomeQuotaUsedMB = info.HomeQuotaUsedMB
		out.HomeQuotaSoftMB = info.HomeQuotaSoftMB
		out.HomeQuotaHardMB = info.HomeQuotaHardMB
	}

	scope := buildNodeGPUScope(rt, locals)
	out.GPUVisibilityRestricted = scope.Visibility.Restricted
	if rt.MonitorKnown {
		for _, d := range rt.Monitor.GPUDevices {
			idx := int(d.Index)
			if !scope.Visibility.allows(idx) {
				continue
			}
			gpu := UserLiveGPU{
				Index:              idx,
				Name:               strings.TrimSpace(d.Name),
				UtilizationPercent: roundWorkspace(monitorPercent(d.UtilizationPct), 1),
				MemoryUsedMB:       roundWorkspace(finiteNonNegative(d.MemoryUsedMB), 1),
				MemoryTotalMB:      roundWorkspace(finiteNonNegative(d.MemoryTotalMB), 1),
				TemperatureC:       roundWorkspace(finiteNonNegative(d.TemperatureC), 1),
				ComputeProcesses:   d.ComputeProcesses,
				ExclusiveMine:      scope.ExclusiveMine[idx],
				ExclusiveOther:     scope.ExclusiveOther[idx],
			}
			if gpu.ComputeProcesses < 0 {
				gpu.ComputeProcesses = 0
			}
			// 指标过期（节点离线或监控数据陈旧）时不宣称空闲，避免用户据此占卡。
			gpu.Idle = out.MetricsFresh && gpuDeviceIdle(gpu.ComputeProcesses, gpu.MemoryUsedMB, gpu.MemoryTotalMB)
			if gpu.Idle {
				out.IdleGPUCount++
			}
			out.GPUs = append(out.GPUs, gpu)
		}
		sort.Slice(out.GPUs, func(i, j int) bool { return out.GPUs[i].Index < out.GPUs[j].Index })
	}

	mapped := make(map[string]bool, len(in.MappedUsers))
	for _, u := range in.MappedUsers {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		mapped[u] = true
	}
	mapped[in.Me] = true
	for _, n := range in.Notices {
		if strings.TrimSpace(n.NodeID) != in.NodeID || !mapped[n.Username] {
			// 发布者已解绑该节点：声明不再展示。
			continue
		}
		d := decorateGPUNotice(n, in.Me, in.RealNames, in.Contacts, now)
		if d.Status != gpuNoticeStatusActive {
			continue
		}
		out.Notices = append(out.Notices, d)
	}
	peers := make([]string, 0, len(in.Contacts))
	for u := range mapped {
		if u != in.Me && in.Contacts[u] {
			peers = append(peers, u)
		}
	}
	sort.Strings(peers)
	for _, u := range peers {
		out.Peers = append(out.Peers, UserLivePeer{Username: u, DisplayName: formatUserDisplayName(u, in.RealNames[u])})
	}
	return out
}

// ---------- 纯函数：占卡声明 ----------

func effectiveGPUNoticeStatus(n NodeGPUNotice, now time.Time) string {
	if n.Status == gpuNoticeStatusActive && !n.ExpiresAt.After(now) {
		return gpuNoticeStatusExpired
	}
	return n.Status
}

// decorateGPUNotice 按 me 的视角填写声明的显示字段。发布者是本人，或已在该节点上与本人互见身份
// （nodeContacts 是该声明所在节点的互见集合）时返回真实用户名与姓名；否则用户名置空、
// 显示名换成固定的占位名（不含声明编号以外的任何可关联信息）。
func decorateGPUNotice(n NodeGPUNotice, me string, realNames map[string]string, nodeContacts map[string]bool, now time.Time) NodeGPUNotice {
	n.Status = effectiveGPUNoticeStatus(n, now)
	n.IsMine = n.Username != "" && n.Username == me
	n.IdentityRevealed = n.IsMine || (n.Username != "" && nodeContacts[n.Username])
	if n.IdentityRevealed {
		n.DisplayName = formatUserDisplayName(n.Username, realNames[n.Username])
	} else {
		n.Username = ""
		n.DisplayName = anonymousNodeMemberName
	}
	if n.GPUIndices == nil {
		n.GPUIndices = []int{}
	}
	n.RemainingMinutes = 0
	if n.Status == gpuNoticeStatusActive {
		n.RemainingMinutes = int(math.Ceil(n.ExpiresAt.Sub(now).Minutes()))
	}
	return n
}

type userGPUNoticeCreateReq struct {
	GPUIndices    []int   `json:"gpu_indices"`
	DurationHours float64 `json:"duration_hours"`
	TaskType      string  `json:"task_type"`
	Note          string  `json:"note"`
	AllowRequest  *bool   `json:"allow_request"`
}

// normalizeGPUNoticeCreate 校验并整理发布请求（不含节点 GPU 范围校验）。allow_request 缺省为 true。
func normalizeGPUNoticeCreate(req userGPUNoticeCreateReq, nodeID string, me string, now time.Time) (NodeGPUNotice, error) {
	idxs, err := normalizeGPUIndexList(req.GPUIndices)
	if err != nil {
		return NodeGPUNotice{}, err
	}
	if len(idxs) == 0 {
		return NodeGPUNotice{}, workspaceBadRequest("invalid_gpu_indices", "至少选择一块 GPU")
	}
	if !validWorkspaceHours(req.DurationHours, gpuNoticeMinHours, gpuNoticeMaxHours) {
		return NodeGPUNotice{}, workspaceBadRequest("invalid_duration", fmt.Sprintf("占用时长需在 %.1f 到 %.0f 小时之间", gpuNoticeMinHours, gpuNoticeMaxHours))
	}
	allow := true
	if req.AllowRequest != nil {
		allow = *req.AllowRequest
	}
	return NodeGPUNotice{
		NodeID:       nodeID,
		Username:     me,
		GPUIndices:   idxs,
		TaskType:     clipWorkspaceText(req.TaskType, gpuNoticeTaskTypeMaxRunes),
		Note:         clipWorkspaceText(req.Note, gpuNoticeNoteMaxRunes),
		AllowRequest: allow,
		StartsAt:     now,
		ExpiresAt:    now.Add(workspaceHoursDuration(req.DurationHours)),
		Status:       gpuNoticeStatusActive,
	}, nil
}

func checkGPUNoticeQuota(activeCount int) error {
	if activeCount >= gpuNoticeMaxActivePerNode {
		return errGPUNoticeLimitReached
	}
	return nil
}

// checkGPUNoticeOwnedActive：声明必须属于该节点（否则按不存在处理）、属于本人、且仍在有效期内。
func checkGPUNoticeOwnedActive(cur *NodeGPUNotice, me string, nodeID string, now time.Time) error {
	if strings.TrimSpace(cur.NodeID) != nodeID {
		return sql.ErrNoRows
	}
	if cur.Username != me {
		return errGPUNoticeNotOwner
	}
	if effectiveGPUNoticeStatus(*cur, now) != gpuNoticeStatusActive {
		return errGPUNoticeNotActive
	}
	return nil
}

func applyGPUNoticeRelease(cur *NodeGPUNotice, me string, nodeID string, now time.Time) error {
	if err := checkGPUNoticeOwnedActive(cur, me, nodeID, now); err != nil {
		return err
	}
	cur.Status = gpuNoticeStatusReleased
	cur.UpdatedAt = now
	return nil
}

// applyGPUNoticeExtend 在原到期时间上延长 add，但到期时间不超过 now + 168 小时。
func applyGPUNoticeExtend(cur *NodeGPUNotice, me string, nodeID string, add time.Duration, now time.Time) error {
	if err := checkGPUNoticeOwnedActive(cur, me, nodeID, now); err != nil {
		return err
	}
	limit := now.Add(workspaceHoursDuration(gpuNoticeMaxHours))
	next := cur.ExpiresAt.Add(add)
	if next.After(limit) {
		next = limit
	}
	if !next.After(cur.ExpiresAt) {
		return errGPUNoticeExtendCapped
	}
	cur.ExpiresAt = next
	cur.UpdatedAt = now
	return nil
}

// ---------- 纯函数：同节点身份互见 ----------

// canonicalPeerPair 把两名用户整理成 node_peer_contacts 的 (user_a, user_b)：按字节序较小者在前
// （与表上 COLLATE "C" 的 CHECK (user_a < user_b) 一致）。任一为空或是同一人时 ok=false。
func canonicalPeerPair(x string, y string) (a string, b string, ok bool) {
	x = strings.TrimSpace(x)
	y = strings.TrimSpace(y)
	if x == "" || y == "" || x == y {
		return "", "", false
	}
	if x < y {
		return x, y, true
	}
	return y, x, true
}

// gpuRequestPeerContact：已接受的约卡请求让发起人与接受人（replied_by）在该节点上互见身份。
// 其余状态（待处理、拒绝、撤回）不产生互见记录。
func gpuRequestPeerContact(r NodeGPURequest) (NodePeerContact, bool) {
	nodeID := strings.TrimSpace(r.NodeID)
	if r.Status != gpuRequestStatusAccepted || nodeID == "" {
		return NodePeerContact{}, false
	}
	a, b, ok := canonicalPeerPair(r.FromUsername, r.RepliedBy)
	if !ok {
		return NodePeerContact{}, false
	}
	id := r.ID
	return NodePeerContact{NodeID: nodeID, UserA: a, UserB: b, RevealedByRequestID: &id}, true
}

// peerContactSet 是某个用户（me）在各节点上已互见身份的同学：node_id → 对方用户名。
type peerContactSet map[string]map[string]bool

// newPeerContactSet 从 me 参与的互见记录里取出“对方”；与 me 无关的行忽略。
func newPeerContactSet(me string, rows []NodePeerContact) peerContactSet {
	me = strings.TrimSpace(me)
	out := peerContactSet{}
	for _, r := range rows {
		nodeID := strings.TrimSpace(r.NodeID)
		a, b := strings.TrimSpace(r.UserA), strings.TrimSpace(r.UserB)
		var other string
		switch me {
		case a:
			other = b
		case b:
			other = a
		default:
			continue
		}
		if nodeID == "" || other == "" || other == me {
			continue
		}
		if out[nodeID] == nil {
			out[nodeID] = map[string]bool{}
		}
		out[nodeID][other] = true
	}
	return out
}

// hasPeerContact：me 与 other 是否已在 nodeID 上互见身份（集合按 me 构建）。
func (s peerContactSet) hasPeerContact(nodeID string, other string) bool {
	return s[strings.TrimSpace(nodeID)][strings.TrimSpace(other)]
}

// ---------- 纯函数：约卡请求 ----------

func checkGPURequestRate(recentCount int) error {
	if recentCount >= gpuRequestMaxPerWindow {
		return errGPURequestRateLimited
	}
	return nil
}

// gpuRequestVisibleTo：本人发出、发给本人、或发给本人已绑定节点的全体用户。
func gpuRequestVisibleTo(r NodeGPURequest, me string, myNodes map[string]bool) bool {
	return r.FromUsername == me || r.ToUsername == me || (r.ToUsername == "" && myNodes[r.NodeID])
}

// gpuRequestCanRespond：待处理、不是本人发出、发给本人或本节点全体，且本人仍绑定该节点。
func gpuRequestCanRespond(r NodeGPURequest, me string, myNodes map[string]bool) bool {
	return r.Status == gpuRequestStatusPending &&
		r.FromUsername != me &&
		(r.ToUsername == "" || r.ToUsername == me) &&
		myNodes[r.NodeID]
}

func normalizeGPURequestAction(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "accept":
		return "accept", nil
	case "decline":
		return "decline", nil
	case "cancel":
		return "cancel", nil
	}
	return "", workspaceBadRequest("invalid_action", "action 仅支持 accept、decline 或 cancel")
}

// applyGPURequestResponse：cancel 只能由发起人撤回；accept / decline 只能由目标用户
// （或广播请求所在节点的其他用户）处理；都只对 pending 请求生效。无关用户按不存在处理。
func applyGPURequestResponse(cur *NodeGPURequest, me string, action string, reply string, myNodes map[string]bool, now time.Time) error {
	if !gpuRequestVisibleTo(*cur, me, myNodes) {
		return sql.ErrNoRows
	}
	switch action {
	case "cancel":
		if cur.FromUsername != me {
			return errGPURequestNotAllowed
		}
		if cur.Status != gpuRequestStatusPending {
			return errGPURequestNotPending
		}
		cur.Status = gpuRequestStatusCancelled
	case "accept", "decline":
		if cur.FromUsername == me || (cur.ToUsername != "" && cur.ToUsername != me) || !myNodes[cur.NodeID] {
			return errGPURequestNotAllowed
		}
		if cur.Status != gpuRequestStatusPending {
			return errGPURequestNotPending
		}
		if action == "accept" {
			cur.Status = gpuRequestStatusAccepted
		} else {
			cur.Status = gpuRequestStatusDeclined
		}
	default:
		return workspaceBadRequest("invalid_action", "action 仅支持 accept、decline 或 cancel")
	}
	cur.ReplyMessage = reply
	cur.RepliedBy = me
	t := now
	cur.RepliedAt = &t
	return nil
}

// gpuRequestPartyRevealed：请求里的用户 u 对 me 是否可见。本人总是可见；其他用户只有在请求所在节点上
// 已与 me 互见身份，或这条请求已被接受且 me 与 u 正是它的发起人与接受人时才可见。
// 同节点的第三方不会因为别人之间的接受而看到其中任何一方。空用户名不算可见。
func gpuRequestPartyRevealed(r NodeGPURequest, me string, u string, contacts peerContactSet) bool {
	u = strings.TrimSpace(u)
	switch {
	case u == "":
		return false
	case u == me:
		return true
	case contacts.hasPeerContact(r.NodeID, u):
		return true
	}
	contact, ok := gpuRequestPeerContact(r)
	if !ok {
		return false
	}
	a, b, ok := canonicalPeerPair(me, u)
	return ok && contact.UserA == a && contact.UserB == b
}

// gpuRequestCounterparty 是 me 视角下这条请求的“对方”：收到的请求是发起人；发出的请求是目标用户，
// 广播则是处理了它的人。还没有对方（待处理或被本人撤回的广播）时返回空串。
func gpuRequestCounterparty(r NodeGPURequest, me string) string {
	switch {
	case r.FromUsername != me:
		return r.FromUsername
	case r.ToUsername != "":
		return r.ToUsername
	case r.RepliedBy != me:
		return r.RepliedBy
	}
	return ""
}

// gpuRequestRevealedUsernames 返回这条请求里对 me 可见的用户名，处理器只读取这些人的姓名。
func gpuRequestRevealedUsernames(r NodeGPURequest, me string, contacts peerContactSet) []string {
	out := make([]string, 0, 3)
	for _, u := range []string{r.FromUsername, r.ToUsername, r.RepliedBy} {
		if gpuRequestPartyRevealed(r, me, u, contacts) {
			out = append(out, u)
		}
	}
	return out
}

// decorateGPURequest 按 me 的视角填写显示名与操作标记，并在输出前脱敏：先用真实用户名算出
// is_broadcast / is_outgoing / can_respond / can_cancel，再把对 me 不可见的用户名置空、
// 显示名换成占位名（发起人“同节点匿名同学”；目标“用卡声明发布者（匿名）”，没有关联声明的历史定向请求为
// “同节点匿名成员”；处理人“同节点匿名成员”）。广播的目标显示为“同节点广播”。
func decorateGPURequest(r NodeGPURequest, me string, myNodes map[string]bool, realNames map[string]string, contacts peerContactSet) NodeGPURequest {
	raw := r // 只读：所有判断都基于脱敏前的用户名
	out := r
	if out.GPUIndices == nil {
		out.GPUIndices = []int{}
	}
	out.IsBroadcast = raw.ToUsername == ""
	out.IsOutgoing = raw.FromUsername == me
	out.CanRespond = gpuRequestCanRespond(raw, me, myNodes)
	out.CanCancel = out.IsOutgoing && raw.Status == gpuRequestStatusPending
	revealed := func(u string) bool { return gpuRequestPartyRevealed(raw, me, u, contacts) }
	display := func(u string) string { return formatUserDisplayName(u, realNames[u]) }

	if revealed(raw.FromUsername) {
		out.FromDisplayName = display(raw.FromUsername)
	} else {
		out.FromUsername = ""
		out.FromDisplayName = anonymousRequesterName
	}
	switch {
	case raw.ToUsername == "":
		out.ToDisplayName = broadcastTargetName
	case revealed(raw.ToUsername):
		out.ToDisplayName = display(raw.ToUsername)
	case raw.NoticeID != nil:
		out.ToUsername = ""
		out.ToDisplayName = anonymousNoticeOwnerName
	default:
		out.ToUsername = ""
		out.ToDisplayName = anonymousNodeMemberName
	}
	switch {
	case raw.RepliedBy == "":
		out.RepliedByDisplayName = ""
	case revealed(raw.RepliedBy):
		out.RepliedByDisplayName = display(raw.RepliedBy)
	default:
		out.RepliedBy = ""
		out.RepliedByDisplayName = anonymousNodeMemberName
	}
	counterparty := gpuRequestCounterparty(raw, me)
	out.IdentityRevealed = counterparty != "" && revealed(counterparty)
	return out
}

type userGPURequestCreateReq struct {
	NoticeID      *int64  `json:"notice_id"`
	ToUsername    string  `json:"to_username"`
	GPUIndices    []int   `json:"gpu_indices"`
	DurationHours float64 `json:"duration_hours"`
	Message       string  `json:"message"`
}

// normalizeGPURequestCreate 校验与整理与节点数据无关的字段；duration_hours 缺省（0）按 2 小时。
func normalizeGPURequestCreate(req userGPURequestCreateReq, nodeID string, me string) (NodeGPURequest, error) {
	idxs, err := normalizeGPUIndexList(req.GPUIndices)
	if err != nil {
		return NodeGPURequest{}, err
	}
	hours := req.DurationHours
	if hours == 0 {
		hours = gpuRequestDefaultHours
	}
	if !validWorkspaceHours(hours, gpuRequestMinHours, gpuRequestMaxHours) {
		return NodeGPURequest{}, workspaceBadRequest("invalid_duration", fmt.Sprintf("借用时长需在 %.1f 到 %.0f 小时之间", gpuRequestMinHours, gpuRequestMaxHours))
	}
	to := strings.TrimSpace(req.ToUsername)
	if to != "" && to == me {
		return NodeGPURequest{}, workspaceBadRequest("invalid_target", "不能向自己发起约卡请求")
	}
	var noticeID *int64
	if req.NoticeID != nil {
		if *req.NoticeID <= 0 {
			return NodeGPURequest{}, workspaceBadRequest("invalid_notice", "notice_id 不合法")
		}
		v := *req.NoticeID
		noticeID = &v
	}
	return NodeGPURequest{
		NodeID:        nodeID,
		NoticeID:      noticeID,
		FromUsername:  me,
		ToUsername:    to,
		GPUIndices:    idxs,
		DurationHours: roundWorkspace(hours, 2),
		Message:       clipWorkspaceText(req.Message, gpuRequestMessageMaxRunes),
		Status:        gpuRequestStatusPending,
	}, nil
}

// applyGPURequestNotice 让请求与它回应的占卡声明对齐：声明须在本节点、仍有效、开放约卡、且不是本人发布；
// 目标由后端取声明发布者（调用方不需要、也不会因此得知发布者是谁）；GPU 缺省取声明中的 GPU，
// 指定时只能是声明 GPU 的子集。调用方同时给了 to_username 时，处理器已先确认双方互见身份，
// 这里的“与发布者不一致”因此不会成为猜测匿名发布者的探针。
func applyGPURequestNotice(in *NodeGPURequest, notice NodeGPUNotice, now time.Time) error {
	if strings.TrimSpace(notice.NodeID) != in.NodeID {
		return sql.ErrNoRows
	}
	if effectiveGPUNoticeStatus(notice, now) != gpuNoticeStatusActive {
		return errGPUNoticeNotActive
	}
	if !notice.AllowRequest {
		return errGPUNoticeClosedForRequests
	}
	if notice.Username == in.FromUsername {
		return workspaceBadRequest("invalid_target", "不能向自己的占卡声明发起请求")
	}
	if in.ToUsername == "" {
		in.ToUsername = notice.Username
	} else if in.ToUsername != notice.Username {
		return workspaceBadRequest("invalid_target", "to_username 与占卡声明的发布者不一致")
	}
	if len(in.GPUIndices) == 0 {
		in.GPUIndices = append([]int(nil), notice.GPUIndices...)
	} else if !isSubsetOfInts(in.GPUIndices, notice.GPUIndices) {
		return workspaceBadRequest("invalid_gpu_indices", "只能请求该占卡声明中的 GPU")
	}
	return nil
}

// ---------- 纯函数：积分申请 ----------

type userPointsRequestCreateReq struct {
	PointsType      string  `json:"points_type"`
	NodeID          string  `json:"node_id"`
	RequestedAmount float64 `json:"requested_amount"`
	Category        string  `json:"category"`
	Reason          string  `json:"reason"`
}

func normalizePointsRequestType(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", pointsRequestTypeGeneral:
		return pointsRequestTypeGeneral, nil
	case pointsRequestTypeNodeExclusive:
		return pointsRequestTypeNodeExclusive, nil
	}
	return "", workspaceBadRequest("invalid_points_type", "points_type 仅支持 general 或 node_exclusive")
}

func validPointsRequestAmount(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= pointsRequestMinAmount && v <= pointsRequestMaxAmount
}

// normalizePointsRequestCreate 校验申请字段；node_exclusive 的节点归属由处理器另行校验。
func normalizePointsRequestCreate(req userPointsRequestCreateReq, me string) (PointsRequest, error) {
	pointsType, err := normalizePointsRequestType(req.PointsType)
	if err != nil {
		return PointsRequest{}, err
	}
	if !validPointsRequestAmount(req.RequestedAmount) {
		return PointsRequest{}, workspaceBadRequest("invalid_amount", fmt.Sprintf("申请积分需在 %.0f 到 %.0f 之间", pointsRequestMinAmount, pointsRequestMaxAmount))
	}
	reason := strings.TrimSpace(strings.ReplaceAll(req.Reason, "\x00", ""))
	if reason == "" {
		return PointsRequest{}, workspaceBadRequest("invalid_reason", "申请理由不能为空")
	}
	if utf8.RuneCountInString(reason) > pointsRequestReasonMaxRunes {
		return PointsRequest{}, workspaceBadRequest("invalid_reason", fmt.Sprintf("申请理由不能超过 %d 个字", pointsRequestReasonMaxRunes))
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if pointsType == pointsRequestTypeNodeExclusive {
		if nodeID == "" {
			return PointsRequest{}, workspaceBadRequest("invalid_node", "申请节点专属积分时必须选择节点")
		}
	} else {
		nodeID = ""
	}
	return PointsRequest{
		Username:        me,
		PointsType:      pointsType,
		NodeID:          nodeID,
		RequestedAmount: round4(req.RequestedAmount),
		Category:        clipWorkspaceText(req.Category, pointsRequestCategoryMaxRunes),
		Reason:          reason,
		Status:          pointsRequestStatusPending,
	}, nil
}

func checkPointsRequestPending(pendingCount int) error {
	if pendingCount > 0 {
		return errPointsRequestPendingExists
	}
	return nil
}

func normalizePointsRequestStatusFilter(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return "all", nil
	case pointsRequestStatusPending:
		return pointsRequestStatusPending, nil
	case pointsRequestStatusApproved:
		return pointsRequestStatusApproved, nil
	case pointsRequestStatusRejected:
		return pointsRequestStatusRejected, nil
	}
	return "", workspaceBadRequest("invalid_status", "status 仅支持 pending、approved、rejected 或 all")
}

func checkPointsRequestReviewable(cur *PointsRequest, reviewer string) error {
	if strings.TrimSpace(reviewer) != "" && cur.Username == strings.TrimSpace(reviewer) {
		return errPointsRequestSelfReview
	}
	if cur.Status != pointsRequestStatusPending {
		return errPointsRequestNotPending
	}
	return nil
}

// applyPointsRequestApproval：approvedAmount <= 0 时按申请额度通过。
func applyPointsRequestApproval(cur *PointsRequest, reviewer string, approvedAmount float64, note string, now time.Time) error {
	if err := checkPointsRequestReviewable(cur, reviewer); err != nil {
		return err
	}
	amount := approvedAmount
	if amount <= 0 {
		amount = cur.RequestedAmount
	}
	amount = round4(amount)
	if amount <= 0 || amount > pointsRequestMaxAmount {
		return workspaceBadRequest("invalid_amount", fmt.Sprintf("通过额度需在 0 到 %.0f 之间", pointsRequestMaxAmount))
	}
	cur.Status = pointsRequestStatusApproved
	cur.ApprovedAmount = &amount
	cur.ReviewedBy = strings.TrimSpace(reviewer)
	cur.ReviewNote = note
	t := now
	cur.ReviewedAt = &t
	return nil
}

func applyPointsRequestRejection(cur *PointsRequest, reviewer string, note string, now time.Time) error {
	if err := checkPointsRequestReviewable(cur, reviewer); err != nil {
		return err
	}
	cur.Status = pointsRequestStatusRejected
	cur.ApprovedAmount = nil
	cur.ReviewedBy = strings.TrimSpace(reviewer)
	cur.ReviewNote = note
	t := now
	cur.ReviewedAt = &t
	return nil
}

// pointsRequestCreditPlan 是审批通过后的加分动作：积分池、节点、额度、积分记录 method 与备注。
type pointsRequestCreditPlan struct {
	Scope  string // general | node_exclusive
	NodeID string
	Amount float64
	Method string
	Reason string
}

func pointsRequestCreditReason(r PointsRequest) string {
	reason := fmt.Sprintf("积分申请 #%d 通过", r.RequestID)
	if note := strings.TrimSpace(r.ReviewNote); note != "" {
		reason += "：" + note
	}
	return reason
}

func pointsRequestCreditPlanFor(r PointsRequest) (pointsRequestCreditPlan, error) {
	if r.ApprovedAmount == nil || *r.ApprovedAmount <= 0 {
		return pointsRequestCreditPlan{}, errors.New("通过额度不合法")
	}
	plan := pointsRequestCreditPlan{Amount: round4(*r.ApprovedAmount), Reason: pointsRequestCreditReason(r)}
	switch r.PointsType {
	case pointsRequestTypeGeneral:
		plan.Scope = pointsRequestTypeGeneral
		plan.Method = "points_adjust_plus"
	case pointsRequestTypeNodeExclusive:
		plan.Scope = pointsRequestTypeNodeExclusive
		plan.NodeID = strings.TrimSpace(r.NodeID)
		plan.Method = "points_adjust_node_plus"
		if plan.NodeID == "" {
			return pointsRequestCreditPlan{}, errors.New("节点专属积分申请缺少 node_id")
		}
	default:
		return pointsRequestCreditPlan{}, fmt.Errorf("不支持的积分类型：%s", r.PointsType)
	}
	return plan, nil
}

// ---------- 存储抽象 ----------

// userWorkspaceBackend 是本文件处理器依赖的数据操作。生产环境由 storeUserWorkspaceBackend
// （*Store 加上服务端现有的价格 / 配额 / 限速辅助函数）实现；单元测试注入内存实现。
// 带 check / mutate / decide 回调的方法在事务（及行锁 / advisory lock）内调用回调，
// 业务规则因此只写一份，且并发请求不会越过上限。
type userWorkspaceBackend interface {
	ListUserNodeMappings(ctx context.Context, username string) ([]UserNodeAccount, error)
	ListNodeMappedUsernames(ctx context.Context, nodeIDs []string) (map[string][]string, error)
	LookupRealNames(ctx context.Context, usernames []string) (map[string]string, error)
	LookupNodeStatus(ctx context.Context, nodeID string) (NodeStatus, bool, error)
	GetNodeMonitorStatus(ctx context.Context, nodeID string) (NodeMonitorStatus, bool, error)
	GetLatestNodeRuntimeSnapshot(ctx context.Context, nodeID string) (NodeRuntimeSnapshot, bool, error)
	GetNodeUserGPUVisibility(ctx context.Context, nodeID string, localUsername string) (*NodeUserGPUVisibility, bool, error)
	ListNodeExclusiveGPUAssignments(ctx context.Context, nodeID string, limit int) ([]NodeExclusiveGPUAssignment, error)
	MappedNodeInfos(ctx context.Context, rows []UserNodeAccount) ([]UserMappedNodeInfo, error)
	GetPlatformSettings(ctx context.Context) (PlatformSettings, error)

	ListActiveNodeGPUNotices(ctx context.Context, nodeIDs []string, now time.Time) ([]NodeGPUNotice, error)
	GetNodeGPUNotice(ctx context.Context, id int64) (NodeGPUNotice, error)
	CreateNodeGPUNotice(ctx context.Context, in NodeGPUNotice, now time.Time, check func(activeCount int) error) (NodeGPUNotice, error)
	UpdateNodeGPUNotice(ctx context.Context, id int64, now time.Time, mutate func(cur *NodeGPUNotice) error) (NodeGPUNotice, error)

	ListNodeGPURequestsForUser(ctx context.Context, username string, nodeIDs []string, limit int) ([]NodeGPURequest, error)
	CreateNodeGPURequest(ctx context.Context, in NodeGPURequest, now time.Time, check func(recentCount int) error) (NodeGPURequest, error)
	// UpdateNodeGPURequest 在 mutate 把请求改为 accepted 时，于同一事务里写入发起人与接受人在该节点上的
	// 互见记录（gpuRequestPeerContact，已存在则不变）；拒绝与撤回不写入。
	UpdateNodeGPURequest(ctx context.Context, id int64, now time.Time, mutate func(cur *NodeGPURequest) error) (NodeGPURequest, error)

	ListNodePeerContacts(ctx context.Context, username string, nodeIDs []string) ([]NodePeerContact, error)
	HasNodePeerContact(ctx context.Context, nodeID string, userA string, userB string) (bool, error)

	ListPointsRequestsByUser(ctx context.Context, username string, limit int) ([]PointsRequest, error)
	CreatePointsRequest(ctx context.Context, in PointsRequest, now time.Time, check func(pendingCount int) error) (PointsRequest, error)
	ListPointsRequestsForReview(ctx context.Context, status string, limit int) ([]PointsRequestReviewItem, error)
	ReviewPointsRequest(ctx context.Context, id int64, now time.Time, decide func(cur *PointsRequest) error, cfg Config) (PointsRequest, error)
	RefreshLimitsAfterPointsCredit(ctx context.Context, username string)
}

// storeUserWorkspaceBackend 是生产实现：SQL 走 *Store，价格 / 配额与限速刷新复用 Server 现有逻辑。
type storeUserWorkspaceBackend struct {
	*Store
	srv *Server
}

func (b storeUserWorkspaceBackend) LookupNodeStatus(ctx context.Context, nodeID string) (NodeStatus, bool, error) {
	st, err := b.Store.GetNodeStatus(ctx, nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeStatus{}, false, nil
	}
	if err != nil {
		return NodeStatus{}, false, err
	}
	return st, true, nil
}

func (b storeUserWorkspaceBackend) MappedNodeInfos(ctx context.Context, rows []UserNodeAccount) ([]UserMappedNodeInfo, error) {
	return b.srv.buildUserMappedNodeInfos(ctx, rows)
}

// RefreshLimitsAfterPointsCredit 与管理员手动加分一致：加分后按新的可用积分重算 CPU 限速、GPU 限制与内存限额。
func (b storeUserWorkspaceBackend) RefreshLimitsAfterPointsCredit(ctx context.Context, username string) {
	u, err := b.Store.GetUser(ctx, username)
	if err != nil {
		log.Printf("积分申请通过后读取余额失败 username=%s err=%v", username, err)
		return
	}
	usable := u.UsableBalance()
	reason := fmt.Sprintf("积分申请审批通过后重算限制（%s）", username)
	if _, err := b.srv.refreshCPUQuotaForBillingUser(ctx, username, usable, reason); err != nil {
		log.Printf("积分申请通过后刷新 CPU 限速失败 username=%s err=%v", username, err)
	}
	if _, err := b.srv.refreshGPUAccessForBillingUser(ctx, username, usable, reason); err != nil {
		log.Printf("积分申请通过后刷新 GPU 限制失败 username=%s err=%v", username, err)
	}
	if _, err := b.srv.refreshMemoryLimitForBillingUser(ctx, username, usable, reason); err != nil {
		log.Printf("积分申请通过后刷新内存限额失败 username=%s err=%v", username, err)
	}
}

func (s *Server) userWorkspace() userWorkspaceBackend {
	if s.userWorkspaceStore != nil {
		return s.userWorkspaceStore
	}
	if s.store == nil {
		return nil
	}
	return storeUserWorkspaceBackend{Store: s.store, srv: s}
}

func (s *Server) userWorkspaceNow() time.Time {
	if s.userWorkspaceClock != nil {
		return s.userWorkspaceClock()
	}
	return time.Now()
}

// ---------- 路由 ----------

// registerUserWorkspaceRoutes 挂在 /api/user（authSession）下。凡是带 :node_id 的接口，
// 处理器都会先确认当前用户绑定了该节点，否则返回 403。
func (s *Server) registerUserWorkspaceRoutes(user *gin.RouterGroup) {
	user.GET("/nodes/live", s.handleUserNodesLive)
	user.GET("/nodes/gpu-requests", s.handleUserGPURequestsList)
	user.POST("/nodes/gpu-requests/:id/respond", s.handleUserGPURequestRespond)
	user.POST("/nodes/:node_id/gpu-notices", s.handleUserGPUNoticeCreate)
	user.POST("/nodes/:node_id/gpu-notices/:id/release", s.handleUserGPUNoticeRelease)
	user.POST("/nodes/:node_id/gpu-notices/:id/extend", s.handleUserGPUNoticeExtend)
	user.POST("/nodes/:node_id/gpu-requests", s.handleUserGPURequestCreate)
	user.GET("/points-requests", s.handleUserPointsRequestsList)
	user.POST("/points-requests", s.handleUserPointsRequestCreate)
}

// registerAdminPointsRequestRoutes 挂在 /api/admin（authAdmin）下。审批通过即加分，
// 因此与手动调整积分（/points/adjust）同一权限：管理员，或有“积分用户管理”权限的高级用户。
func (s *Server) registerAdminPointsRequestRoutes(admin *gin.RouterGroup) {
	admin.GET("/points-requests", s.requirePointsUsersPermission(), s.handleAdminPointsRequestsList)
	admin.POST("/points-requests/:id/approve", s.requirePointsUsersPermission(), s.handleAdminPointsRequestApprove)
	admin.POST("/points-requests/:id/reject", s.requirePointsUsersPermission(), s.handleAdminPointsRequestReject)
}

// ---------- 处理器公共部分 ----------

// userNodeMappingIndex 把映射行整理为“节点 → 本地账号（升序）”，节点按 node_id 升序。
type userNodeMappingIndex struct {
	Order  []string
	Locals map[string][]string
}

func indexUserNodeMappings(rows []UserNodeAccount) userNodeMappingIndex {
	idx := userNodeMappingIndex{Order: []string{}, Locals: map[string][]string{}}
	seen := map[string]map[string]bool{}
	for _, r := range rows {
		nodeID := strings.TrimSpace(r.NodeID)
		local := strings.TrimSpace(r.LocalUsername)
		if nodeID == "" || local == "" {
			continue
		}
		if seen[nodeID] == nil {
			seen[nodeID] = map[string]bool{}
			idx.Order = append(idx.Order, nodeID)
		}
		if seen[nodeID][local] {
			continue
		}
		seen[nodeID][local] = true
		idx.Locals[nodeID] = append(idx.Locals[nodeID], local)
	}
	sort.Strings(idx.Order)
	for nodeID := range idx.Locals {
		sort.Strings(idx.Locals[nodeID])
	}
	return idx
}

func (m userNodeMappingIndex) has(nodeID string) bool {
	return len(m.Locals[strings.TrimSpace(nodeID)]) > 0
}

func (m userNodeMappingIndex) nodeSet() map[string]bool {
	out := make(map[string]bool, len(m.Order))
	for _, id := range m.Order {
		out[id] = true
	}
	return out
}

func (m userNodeMappingIndex) accountRows() []UserNodeAccount {
	out := make([]UserNodeAccount, 0, len(m.Order))
	for _, nodeID := range m.Order {
		for _, local := range m.Locals[nodeID] {
			out = append(out, UserNodeAccount{NodeID: nodeID, LocalUsername: local})
		}
	}
	return out
}

// workspaceSession 取得存储后端与当前登录用户；失败时已写好响应。
func (s *Server) workspaceSession(c *gin.Context) (userWorkspaceBackend, string, bool) {
	b := s.userWorkspace()
	if b == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "存储未初始化"})
		return nil, "", false
	}
	me := strings.TrimSpace(c.GetString("auth_user"))
	if me == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return nil, "", false
	}
	return b, me, true
}

func (s *Server) loadUserNodeMappingIndex(c *gin.Context, b userWorkspaceBackend, me string) (userNodeMappingIndex, bool) {
	rows, err := b.ListUserNodeMappings(c.Request.Context(), me)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return userNodeMappingIndex{}, false
	}
	return indexUserNodeMappings(rows), true
}

// requireMappedUserNode 校验路径里的 :node_id 是当前用户已绑定的节点，否则 403。
func (s *Server) requireMappedUserNode(c *gin.Context, b userWorkspaceBackend, me string) (string, userNodeMappingIndex, bool) {
	nodeID := strings.TrimSpace(c.Param("node_id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return "", userNodeMappingIndex{}, false
	}
	idx, ok := s.loadUserNodeMappingIndex(c, b, me)
	if !ok {
		return "", userNodeMappingIndex{}, false
	}
	if !idx.has(nodeID) {
		writeWorkspaceError(c, errUserNodeNotMapped, "")
		return "", userNodeMappingIndex{}, false
	}
	return nodeID, idx, true
}

func parseWorkspaceID(c *gin.Context, name string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param(name)), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return 0, false
	}
	return id, true
}

// bindOptionalWorkspaceJSON 允许空请求体（按零值处理），其余解析错误返回 400。
func bindOptionalWorkspaceJSON(c *gin.Context, out any) bool {
	if err := c.ShouldBindJSON(out); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return false
	}
	return true
}

func loadUserNodeRuntime(ctx context.Context, b userWorkspaceBackend, nodeID string, localUsernames []string) (userNodeRuntime, error) {
	var rt userNodeRuntime
	var err error
	if rt.Status, rt.StatusKnown, err = b.LookupNodeStatus(ctx, nodeID); err != nil {
		return rt, err
	}
	if rt.Monitor, rt.MonitorKnown, err = b.GetNodeMonitorStatus(ctx, nodeID); err != nil {
		return rt, err
	}
	if rt.Snapshot, rt.SnapshotKnown, err = b.GetLatestNodeRuntimeSnapshot(ctx, nodeID); err != nil {
		return rt, err
	}
	rt.Visibility = make([]*NodeUserGPUVisibility, 0, len(localUsernames))
	for _, local := range localUsernames {
		policy, found, err := b.GetNodeUserGPUVisibility(ctx, nodeID, local)
		if err != nil {
			return rt, err
		}
		if !found {
			policy = nil
		}
		rt.Visibility = append(rt.Visibility, policy)
	}
	if rt.StatusKnown && rt.Status.SSHExclusiveEnabled {
		if rt.Exclusive, err = b.ListNodeExclusiveGPUAssignments(ctx, nodeID, 10000); err != nil {
			return rt, err
		}
	}
	return rt, nil
}

// loadPeerContacts 读取 me 在这些节点上的互见记录。读取失败时返回错误，调用方返回 500，
// 不会退化成“全部可见”。
func loadPeerContacts(ctx context.Context, b userWorkspaceBackend, me string, nodeIDs []string) (peerContactSet, error) {
	ids := uniqTrim(nodeIDs)
	if len(ids) == 0 {
		return peerContactSet{}, nil
	}
	rows, err := b.ListNodePeerContacts(ctx, me, ids)
	if err != nil {
		return nil, err
	}
	return newPeerContactSet(me, rows), nil
}

// decorateGPURequestsFor 按 me 的视角脱敏一组请求：只读取对 me 可见的用户的姓名。
func (s *Server) decorateGPURequestsFor(ctx context.Context, b userWorkspaceBackend, me string, myNodes map[string]bool, rows []NodeGPURequest) ([]NodeGPURequest, error) {
	nodeIDs := make([]string, 0, len(rows))
	for _, r := range rows {
		nodeIDs = append(nodeIDs, r.NodeID)
	}
	contacts, err := loadPeerContacts(ctx, b, me, nodeIDs)
	if err != nil {
		return nil, err
	}
	names := []string{me}
	for _, r := range rows {
		names = append(names, gpuRequestRevealedUsernames(r, me, contacts)...)
	}
	realNames := s.workspaceRealNames(ctx, b, names...)
	out := make([]NodeGPURequest, 0, len(rows))
	for _, r := range rows {
		out = append(out, decorateGPURequest(r, me, myNodes, realNames, contacts))
	}
	return out, nil
}

func (s *Server) workspaceRealNames(ctx context.Context, b userWorkspaceBackend, usernames ...string) map[string]string {
	names, err := b.LookupRealNames(ctx, usernames)
	if err != nil {
		// 姓名只用于展示，失败时退化为只显示用户名。
		log.Printf("读取用户姓名失败：%v", err)
		return map[string]string{}
	}
	return names
}

// ---------- 处理器：实时看板 ----------

// handleUserNodesLive：GET /api/user/nodes/live
func (s *Server) handleUserNodesLive(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	idx, ok := s.loadUserNodeMappingIndex(c, b, me)
	if !ok {
		return
	}
	nodes := make([]UserLiveNode, 0, len(idx.Order))
	if len(idx.Order) == 0 {
		c.JSON(http.StatusOK, gin.H{"nodes": nodes, "generated_at": formatRFC3339InBeijing(now)})
		return
	}
	infos, err := b.MappedNodeInfos(ctx, idx.accountRows())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	infoByNode := make(map[string]*UserMappedNodeInfo, len(infos))
	for i := range infos {
		nodeID := strings.TrimSpace(infos[i].NodeID)
		locals := idx.Locals[nodeID]
		// 同一节点有多个本地账号时，价格与配额取排序后的第一个账号。
		if _, exists := infoByNode[nodeID]; !exists || (len(locals) > 0 && infos[i].LocalUsername == locals[0]) {
			infoByNode[nodeID] = &infos[i]
		}
	}
	sshHost := ""
	if settings, err := b.GetPlatformSettings(ctx); err == nil {
		sshHost = strings.TrimSpace(settings.ProvisionSSHHost)
	} else {
		log.Printf("读取平台设置失败：%v", err)
	}
	notices, err := b.ListActiveNodeGPUNotices(ctx, idx.Order, now)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	noticesByNode := map[string][]NodeGPUNotice{}
	for _, n := range notices {
		noticesByNode[strings.TrimSpace(n.NodeID)] = append(noticesByNode[strings.TrimSpace(n.NodeID)], n)
	}
	// 绑定名单只用于过滤（发布者已解绑的声明不展示、同节点用户只列仍绑定的同学），不进入响应。
	mappedUsers, err := b.ListNodeMappedUsernames(ctx, idx.Order)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	contacts, err := loadPeerContacts(ctx, b, me, idx.Order)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// 只读取本人与已互见同学的姓名：可见的声明发布者、同节点用户都在这个范围内。
	nameSet := []string{me}
	for _, nodeID := range idx.Order {
		for u := range contacts[nodeID] {
			nameSet = append(nameSet, u)
		}
	}
	realNames := s.workspaceRealNames(ctx, b, nameSet...)

	for _, nodeID := range idx.Order {
		locals := idx.Locals[nodeID]
		rt, err := loadUserNodeRuntime(ctx, b, nodeID, locals)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		nodes = append(nodes, buildUserLiveNode(userLiveNodeInput{
			NodeID:         nodeID,
			LocalUsernames: locals,
			Me:             me,
			Runtime:        rt,
			Info:           infoByNode[nodeID],
			Notices:        noticesByNode[nodeID],
			MappedUsers:    mappedUsers[nodeID],
			Contacts:       contacts[nodeID],
			RealNames:      realNames,
			SSHHost:        sshHost,
			Now:            now,
		}))
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "generated_at": formatRFC3339InBeijing(now)})
}

// ---------- 处理器：占卡声明 ----------

// handleUserGPUNoticeCreate：POST /api/user/nodes/:node_id/gpu-notices
func (s *Server) handleUserGPUNoticeCreate(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	nodeID, idx, ok := s.requireMappedUserNode(c, b, me)
	if !ok {
		return
	}
	var req userGPUNoticeCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	in, err := normalizeGPUNoticeCreate(req, nodeID, me, now)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	rt, err := loadUserNodeRuntime(ctx, b, nodeID, idx.Locals[nodeID])
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := buildNodeGPUScope(rt, idx.Locals[nodeID]).checkIndices(in.GPUIndices, true); err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	created, err := b.CreateNodeGPUNotice(ctx, in, now, checkGPUNoticeQuota)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "notice": decorateGPUNotice(created, me, s.workspaceRealNames(ctx, b, me), nil, now)})
}

// handleUserGPUNoticeRelease：POST /api/user/nodes/:node_id/gpu-notices/:id/release
func (s *Server) handleUserGPUNoticeRelease(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	nodeID, _, ok := s.requireMappedUserNode(c, b, me)
	if !ok {
		return
	}
	id, ok := parseWorkspaceID(c, "id")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	updated, err := b.UpdateNodeGPUNotice(ctx, id, now, func(cur *NodeGPUNotice) error {
		return applyGPUNoticeRelease(cur, me, nodeID, now)
	})
	if err != nil {
		writeWorkspaceError(c, err, "占卡声明不存在")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "notice": decorateGPUNotice(updated, me, s.workspaceRealNames(ctx, b, me), nil, now)})
}

type userGPUNoticeExtendReq struct {
	AddHours float64 `json:"add_hours"`
}

// handleUserGPUNoticeExtend：POST /api/user/nodes/:node_id/gpu-notices/:id/extend
func (s *Server) handleUserGPUNoticeExtend(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	nodeID, _, ok := s.requireMappedUserNode(c, b, me)
	if !ok {
		return
	}
	id, ok := parseWorkspaceID(c, "id")
	if !ok {
		return
	}
	var req userGPUNoticeExtendReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	if !validWorkspaceHours(req.AddHours, gpuNoticeExtendMinHours, gpuNoticeExtendMaxHours) {
		writeWorkspaceError(c, workspaceBadRequest("invalid_duration", fmt.Sprintf("延长时长需在 %.1f 到 %.0f 小时之间", gpuNoticeExtendMinHours, gpuNoticeExtendMaxHours)), "")
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	add := workspaceHoursDuration(req.AddHours)
	updated, err := b.UpdateNodeGPUNotice(ctx, id, now, func(cur *NodeGPUNotice) error {
		return applyGPUNoticeExtend(cur, me, nodeID, add, now)
	})
	if err != nil {
		writeWorkspaceError(c, err, "占卡声明不存在")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "notice": decorateGPUNotice(updated, me, s.workspaceRealNames(ctx, b, me), nil, now)})
}

// ---------- 处理器：约卡请求 ----------

// handleUserGPURequestsList：GET /api/user/nodes/gpu-requests
func (s *Server) handleUserGPURequestsList(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	idx, ok := s.loadUserNodeMappingIndex(c, b, me)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	rows, err := b.ListNodeGPURequestsForUser(ctx, me, idx.Order, gpuRequestListLimit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	myNodes := idx.nodeSet()
	visible := make([]NodeGPURequest, 0, len(rows))
	for _, r := range rows {
		if gpuRequestVisibleTo(r, me, myNodes) {
			visible = append(visible, r)
		}
	}
	items, err := s.decorateGPURequestsFor(ctx, b, me, myNodes, visible)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	pending := 0
	for _, d := range items {
		if d.CanRespond {
			pending++
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "pending_incoming_count": pending})
}

// respondGPURequestFor 按 me 的视角脱敏单条请求后输出。
func (s *Server) respondGPURequestFor(c *gin.Context, b userWorkspaceBackend, me string, myNodes map[string]bool, r NodeGPURequest) {
	items, err := s.decorateGPURequestsFor(c.Request.Context(), b, me, myNodes, []NodeGPURequest{r})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "request": items[0]})
}

// handleUserGPURequestCreate：POST /api/user/nodes/:node_id/gpu-requests
//
// 三种发起方式：广播（不带 to_username / notice_id）；针对一条占卡声明（notice_id，目标由后端取声明发布者，
// 响应里仍按匿名返回）；定向（to_username，只允许发给已在该节点上互见身份的同学，否则 403 gpu_peer_not_revealed）。
func (s *Server) handleUserGPURequestCreate(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	nodeID, idx, ok := s.requireMappedUserNode(c, b, me)
	if !ok {
		return
	}
	var req userGPURequestCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	in, err := normalizeGPURequestCreate(req, nodeID, me)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	// 显式给出的 to_username 必须是已在该节点上互见身份的同学。这一步先于“对方是否绑定该节点”
	// “是否为声明发布者”等检查：陌生用户名无论是否存在、是否在该节点上，都得到同一个 403，
	// 不能用来试探谁绑定了该节点、哪条匿名声明是谁发布的。
	if in.ToUsername != "" {
		revealed, err := b.HasNodePeerContact(ctx, nodeID, me, in.ToUsername)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if !revealed {
			writeWorkspaceError(c, errGPUPeerNotRevealed, "")
			return
		}
	}
	if in.NoticeID != nil {
		notice, err := b.GetNodeGPUNotice(ctx, *in.NoticeID)
		if err == nil {
			err = applyGPURequestNotice(&in, notice, now)
		}
		if err != nil {
			writeWorkspaceError(c, err, "占卡声明不存在")
			return
		}
	}
	if in.ToUsername != "" {
		mapped, err := b.ListNodeMappedUsernames(ctx, []string{nodeID})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		found := false
		for _, u := range mapped[nodeID] {
			if u == in.ToUsername {
				found = true
				break
			}
		}
		if !found {
			writeWorkspaceError(c, workspaceBadRequest("target_not_on_node", "对方没有绑定该节点的账号"), "")
			return
		}
	}
	if len(in.GPUIndices) > 0 {
		rt, err := loadUserNodeRuntime(ctx, b, nodeID, idx.Locals[nodeID])
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if err := buildNodeGPUScope(rt, idx.Locals[nodeID]).checkIndices(in.GPUIndices, false); err != nil {
			writeWorkspaceError(c, err, "")
			return
		}
	}
	created, err := b.CreateNodeGPURequest(ctx, in, now, checkGPURequestRate)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	s.respondGPURequestFor(c, b, me, idx.nodeSet(), created)
}

type userGPURequestRespondReq struct {
	Action       string `json:"action"`
	ReplyMessage string `json:"reply_message"`
}

// handleUserGPURequestRespond：POST /api/user/nodes/gpu-requests/:id/respond
//
// accept 在同一事务里写入双方在该节点上的互见记录，响应里双方身份随即可见；
// decline / cancel 不写入，响应仍按当前用户的视角脱敏。
func (s *Server) handleUserGPURequestRespond(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	id, ok := parseWorkspaceID(c, "id")
	if !ok {
		return
	}
	var req userGPURequestRespondReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	action, err := normalizeGPURequestAction(req.Action)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	idx, ok := s.loadUserNodeMappingIndex(c, b, me)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	myNodes := idx.nodeSet()
	reply := clipWorkspaceText(req.ReplyMessage, gpuRequestMessageMaxRunes)
	updated, err := b.UpdateNodeGPURequest(ctx, id, now, func(cur *NodeGPURequest) error {
		return applyGPURequestResponse(cur, me, action, reply, myNodes, now)
	})
	if err != nil {
		writeWorkspaceError(c, err, "约卡请求不存在")
		return
	}
	s.respondGPURequestFor(c, b, me, myNodes, updated)
}

// ---------- 处理器：积分申请（用户） ----------

// handleUserPointsRequestsList：GET /api/user/points-requests
func (s *Server) handleUserPointsRequestsList(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	items, err := b.ListPointsRequestsByUser(c.Request.Context(), me, pointsRequestUserListLimit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if items == nil {
		items = []PointsRequest{}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// handleUserPointsRequestCreate：POST /api/user/points-requests
func (s *Server) handleUserPointsRequestCreate(c *gin.Context) {
	b, me, ok := s.workspaceSession(c)
	if !ok {
		return
	}
	var req userPointsRequestCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	in, err := normalizePointsRequestCreate(req, me)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	if in.PointsType == pointsRequestTypeNodeExclusive {
		idx, ok := s.loadUserNodeMappingIndex(c, b, me)
		if !ok {
			return
		}
		if !idx.has(in.NodeID) {
			writeWorkspaceError(c, workspaceBadRequest("node_not_mapped", "只能为自己已绑定的节点申请节点专属积分"), "")
			return
		}
	}
	created, err := b.CreatePointsRequest(c.Request.Context(), in, s.userWorkspaceNow(), checkPointsRequestPending)
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "item": created})
}

// ---------- 处理器：积分申请（管理员 / 有“积分用户管理”权限的高级用户） ----------

// canReviewPointsRequests 与 requirePointsUsersPermission 一致：审批通过会给用户加分，等同于手动调整积分。
func canReviewPointsRequests(c *gin.Context) bool {
	switch getAuthRole(c) {
	case "admin":
		return true
	case "power_user":
		return getAuthPerms(c)&permPointsUsers != 0
	}
	return false
}

// handleAdminPointsRequestsList：GET /api/admin/points-requests?status=pending|approved|rejected|all&limit=
func (s *Server) handleAdminPointsRequestsList(c *gin.Context) {
	b := s.userWorkspace()
	if b == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "存储未初始化"})
		return
	}
	status, err := normalizePointsRequestStatusFilter(c.Query("status"))
	if err != nil {
		writeWorkspaceError(c, err, "")
		return
	}
	limit := parseLimit(c.Query("limit"), pointsRequestReviewListDefault, pointsRequestReviewListMax)
	items, err := b.ListPointsRequestsForReview(c.Request.Context(), status, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if items == nil {
		items = []PointsRequestReviewItem{}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type adminPointsRequestApproveReq struct {
	ApprovedAmount *float64 `json:"approved_amount"`
	ReviewNote     string   `json:"review_note"`
}

// handleAdminPointsRequestApprove：POST /api/admin/points-requests/:id/approve
func (s *Server) handleAdminPointsRequestApprove(c *gin.Context) {
	b := s.userWorkspace()
	if b == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "存储未初始化"})
		return
	}
	id, ok := parseWorkspaceID(c, "id")
	if !ok {
		return
	}
	var req adminPointsRequestApproveReq
	if !bindOptionalWorkspaceJSON(c, &req) {
		return
	}
	amount := 0.0
	if req.ApprovedAmount != nil {
		amount = *req.ApprovedAmount
		if math.IsNaN(amount) || math.IsInf(amount, 0) || amount > pointsRequestMaxAmount {
			writeWorkspaceError(c, workspaceBadRequest("invalid_amount", fmt.Sprintf("通过额度需在 0 到 %.0f 之间", pointsRequestMaxAmount)), "")
			return
		}
	}
	note := clipWorkspaceText(req.ReviewNote, pointsRequestReviewNoteMaxRunes)
	reviewer := s.currentOperator(c)
	ctx := c.Request.Context()
	now := s.userWorkspaceNow()
	updated, err := b.ReviewPointsRequest(ctx, id, now, func(cur *PointsRequest) error {
		return applyPointsRequestApproval(cur, reviewer, amount, note, now)
	}, s.cfg)
	if err != nil {
		writeWorkspaceError(c, err, "积分申请不存在")
		return
	}
	b.RefreshLimitsAfterPointsCredit(ctx, updated.Username)
	c.JSON(http.StatusOK, gin.H{"ok": true, "item": updated})
}

type adminPointsRequestRejectReq struct {
	ReviewNote string `json:"review_note"`
}

// handleAdminPointsRequestReject：POST /api/admin/points-requests/:id/reject
func (s *Server) handleAdminPointsRequestReject(c *gin.Context) {
	b := s.userWorkspace()
	if b == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "存储未初始化"})
		return
	}
	id, ok := parseWorkspaceID(c, "id")
	if !ok {
		return
	}
	var req adminPointsRequestRejectReq
	if !bindOptionalWorkspaceJSON(c, &req) {
		return
	}
	note := clipWorkspaceText(req.ReviewNote, pointsRequestReviewNoteMaxRunes)
	if note == "" {
		writeWorkspaceError(c, workspaceBadRequest("invalid_review_note", "驳回时必须填写原因"), "")
		return
	}
	reviewer := s.currentOperator(c)
	now := s.userWorkspaceNow()
	updated, err := b.ReviewPointsRequest(c.Request.Context(), id, now, func(cur *PointsRequest) error {
		return applyPointsRequestRejection(cur, reviewer, note, now)
	}, s.cfg)
	if err != nil {
		writeWorkspaceError(c, err, "积分申请不存在")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "item": updated})
}

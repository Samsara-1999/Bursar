package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

type Server struct {
	cfg   Config
	store *Store
	metr  *controllerMetrics

	turnstileVerifyURL  string
	turnstileHTTPClient *http.Client

	nodeActionsMu      sync.Mutex
	nodeActions        map[string][]Action
	pointsResetMu      sync.Mutex
	usageDeleteMu      sync.Mutex
	cpuQuotaMu         sync.Mutex
	cpuQuotaState      map[string]float64 // key: node_id::local_username
	memoryLimitMu      sync.Mutex
	memoryLimitState   map[string]float64 // key: node_id::local_username, value=memory_limit_gb
	gpuAccessMu        sync.Mutex
	gpuAccessState     map[string]bool // key: node_id::local_username, true=blocked
	gpuVisibilityMu    sync.Mutex
	gpuVisibilityState map[string]string // key: node_id::local_username, value=sorted gpu indices signature, e.g. "0,1,2"
	agentSessionMu     sync.Mutex
	agentSessionState  map[string]string // key: node_id, value=last seen agent_session_id
	agentAuthLog       *agentAuthFailureLogger
	securitySignalMu   sync.Mutex
	securitySignalSeen map[string]securitySignalState // key: node_id::event_type
	haSyncMu           sync.Mutex
	haSyncRunning      bool

	// 通行密钥：进行中的 WebAuthn 仪式（内存，5 分钟有效、单次使用）。
	// passkeyStore 为空时使用 store；单元测试可注入内存实现。
	passkeyCeremoniesMu sync.Mutex
	passkeyCeremonies   *passkeyCeremonyStore
	passkeyStore        passkeyBackend

	// 我的节点看板 / 占卡声明 / 约卡请求 / 积分申请：userWorkspaceStore 为空时使用 store，
	// userWorkspaceClock 为空时使用 time.Now；单元测试可注入内存实现与固定时钟。
	userWorkspaceStore userWorkspaceBackend
	userWorkspaceClock func() time.Time
}

type securitySignalState struct {
	Active       bool
	LastActiveAt time.Time
}

const (
	permViewBoard           = 1
	permViewNodes           = 2
	permReviewRequests      = 4
	permManageNodes         = 8
	permManagePoints        = 16
	permManagePlatformUsers = 32
	permPointsUsers         = 64
	permPointsBatchFiltered = 128
	permPointsBatchAll      = 256
	permPointsRecords       = 512
	permPointsMonthly       = 1024
	permPointsSpecialRules  = 2048
)

const permAnyPoints = permManagePoints | permPointsUsers | permPointsBatchFiltered | permPointsBatchAll | permPointsRecords | permPointsMonthly | permPointsSpecialRules

func NewServer(cfg Config, store *Store) *Server {
	return &Server{
		cfg:                cfg,
		store:              store,
		metr:               &controllerMetrics{},
		turnstileVerifyURL: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
		turnstileHTTPClient: &http.Client{
			Timeout: 8 * time.Second,
		},
		nodeActions:        make(map[string][]Action),
		cpuQuotaState:      make(map[string]float64),
		memoryLimitState:   make(map[string]float64),
		gpuAccessState:     make(map[string]bool),
		gpuVisibilityState: make(map[string]string),
		agentSessionState:  make(map[string]string),
		agentAuthLog:       newAgentAuthFailureLogger(agentAuthFailureLogWindow),
		securitySignalSeen: make(map[string]securitySignalState),
		passkeyCeremonies:  newPasskeyCeremonyStore(passkeyCeremonyTTL, passkeyCeremonyMaxPending),
	}
}

func (s *Server) enqueueNodeAction(nodeID string, action Action) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	actionCopy := action
	if len(action.PIDs) > 0 {
		actionCopy.PIDs = append([]int32(nil), action.PIDs...)
	}
	if len(action.GPUIndices) > 0 {
		actionCopy.GPUIndices = append([]int(nil), action.GPUIndices...)
	}
	if len(action.GPUExclusiveAssignments) > 0 {
		actionCopy.GPUExclusiveAssignments = make([]GPUExclusiveAssignment, len(action.GPUExclusiveAssignments))
		for i := range action.GPUExclusiveAssignments {
			actionCopy.GPUExclusiveAssignments[i] = GPUExclusiveAssignment{
				Username:   strings.TrimSpace(action.GPUExclusiveAssignments[i].Username),
				GPUIndices: append([]int(nil), action.GPUExclusiveAssignments[i].GPUIndices...),
			}
		}
	}
	s.nodeActionsMu.Lock()
	s.nodeActions[nodeID] = append(s.nodeActions[nodeID], actionCopy)
	s.nodeActionsMu.Unlock()

	if isProcessKillActionType(actionCopy.Type) {
		go s.recordProcessKillAction(nodeID, actionCopy)
	}
}

func isProcessKillActionType(actionType string) bool {
	switch strings.TrimSpace(actionType) {
	case "kill_process", "kill_all_processes", "kill_all_user_processes":
		return true
	default:
		return false
	}
}

func (s *Server) recordProcessKillAction(nodeID string, action Action) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	localUsername := strings.TrimSpace(action.Username)
	billingUsername := ""
	if localUsername != "" {
		mappedBilling, mapped, err := s.store.ResolveBillingUsername(ctx, nodeID, localUsername)
		if err != nil {
			log.Printf("[warn] 记录进程终止日志失败：解析平台账号失败 node=%s local=%s err=%v", nodeID, localUsername, err)
		}
		if mapped {
			billingUsername = strings.TrimSpace(mappedBilling)
		}
		if billingUsername == "" {
			billingUsername = localUsername
		}
	}

	if err := s.store.InsertProcessKillRecord(
		ctx,
		nodeID,
		localUsername,
		billingUsername,
		action.Type,
		action.Reason,
		action.PIDs,
	); err != nil {
		log.Printf("[warn] 记录进程终止日志失败：node=%s local=%s action=%s err=%v", nodeID, localUsername, action.Type, err)
	}
}

func (s *Server) popNodeActions(nodeID string) []Action {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil
	}
	s.nodeActionsMu.Lock()
	defer s.nodeActionsMu.Unlock()
	out := s.nodeActions[nodeID]
	delete(s.nodeActions, nodeID)
	return out
}

func quotaStateKey(nodeID, localUsername string) string {
	return strings.TrimSpace(nodeID) + "::" + strings.TrimSpace(localUsername)
}

func memoryLimitStateKey(nodeID, localUsername string) string {
	return strings.TrimSpace(nodeID) + "::" + strings.TrimSpace(localUsername)
}

func securitySignalStateKey(nodeID, eventType string) string {
	return strings.TrimSpace(nodeID) + "::" + strings.TrimSpace(eventType)
}

// 边沿触发 + 恢复静默期：仅在“由正常变为异常”时告警；异常结束后需静默一段时间才认为真正恢复。
func (s *Server) shouldEmitSecuritySignalEvent(
	nodeID string,
	eventType string,
	active bool,
	observedAt time.Time,
	clearHold time.Duration,
) bool {
	nodeID = strings.TrimSpace(nodeID)
	eventType = strings.TrimSpace(eventType)
	if nodeID == "" || eventType == "" {
		return false
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	if clearHold < 0 {
		clearHold = 0
	}
	key := securitySignalStateKey(nodeID, eventType)
	s.securitySignalMu.Lock()
	defer s.securitySignalMu.Unlock()
	prev, ok := s.securitySignalSeen[key]
	if active {
		if ok && prev.Active {
			prev.LastActiveAt = observedAt
			s.securitySignalSeen[key] = prev
			return false
		}
		s.securitySignalSeen[key] = securitySignalState{
			Active:       true,
			LastActiveAt: observedAt,
		}
		return true
	}
	if !ok || !prev.Active {
		return false
	}
	if clearHold > 0 {
		if observedAt.Sub(prev.LastActiveAt) < clearHold {
			return false
		}
	}
	delete(s.securitySignalSeen, key)
	return false
}

func (s *Server) nextCPUQuotaAction(nodeID, localUsername string, quotaPercent float64, reason string, force bool) (Action, bool) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		return Action{}, false
	}
	key := quotaStateKey(nodeID, localUsername)
	s.cpuQuotaMu.Lock()
	prev, hadPrev := s.cpuQuotaState[key]
	if !force {
		if quotaPercent <= 0 && !hadPrev {
			s.cpuQuotaMu.Unlock()
			return Action{}, false
		}
		if hadPrev && prev == quotaPercent {
			s.cpuQuotaMu.Unlock()
			return Action{}, false
		}
	}
	if quotaPercent <= 0 {
		delete(s.cpuQuotaState, key)
	} else {
		s.cpuQuotaState[key] = quotaPercent
	}
	s.cpuQuotaMu.Unlock()
	return Action{
		Type:            "set_cpu_quota",
		Username:        localUsername,
		CPUQuotaPercent: quotaPercent,
		Reason:          reason,
	}, true
}

func (s *Server) enqueueCPUQuotaAction(nodeID, localUsername string, quotaPercent float64, reason string, force bool) bool {
	action, ok := s.nextCPUQuotaAction(nodeID, localUsername, quotaPercent, reason, force)
	if !ok {
		return false
	}
	s.enqueueNodeAction(nodeID, action)
	return true
}

func (s *Server) ensureBillingPlatformUID(ctx context.Context, billingUsername string) (int, error) {
	billingUsername = strings.TrimSpace(billingUsername)
	if billingUsername == "" {
		return 0, errors.New("billing_username 不能为空")
	}
	uid, err := s.store.EnsureUserPlatformUID(ctx, billingUsername)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return uid, err
}

func (s *Server) isNodeLocalIdentityAlignedWithPlatformUID(ctx context.Context, nodeID string, localUsername string, billingUsername string) (bool, int, error) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	billingUsername = strings.TrimSpace(billingUsername)
	if nodeID == "" || localUsername == "" || billingUsername == "" {
		return false, 0, errors.New("node_id/local_username/billing_username 不能为空")
	}
	platformUID, found, err := s.store.LookupAnyAccountPlatformUID(ctx, billingUsername)
	if err != nil {
		return false, 0, err
	}
	if !found || platformUID <= 0 {
		return false, 0, nil
	}
	localUID, localGID, found, err := s.store.GetNodeLocalUserIdentity(ctx, nodeID, localUsername)
	if err != nil {
		return false, platformUID, err
	}
	if !found {
		return false, platformUID, nil
	}
	return localUID == platformUID && localGID == platformUID, platformUID, nil
}

func (s *Server) ensureTargetPlatformUIDAvailable(ctx context.Context, nodeID string, localUsername string, platformUID int) (string, error) {
	owner, found, err := s.store.GetNodeLocalUsernameByUID(ctx, nodeID, platformUID)
	if err != nil {
		return "", err
	}
	owner = strings.TrimSpace(owner)
	if found && owner != "" && owner != strings.TrimSpace(localUsername) {
		return owner, nil
	}
	return "", nil
}

func (s *Server) enqueueNodeIdentitySyncWithDelay(nodeID, localUsername string, platformUID int, sharedWorkspaceUsername string, reason string, delaySeconds int) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.queueNodeIdentitySyncWithDelay(ctx, nodeID, localUsername, platformUID, sharedWorkspaceUsername, reason, delaySeconds); err != nil {
		log.Printf("[warn] 持久化节点身份对齐任务失败：node=%s local=%s billing=%s uid=%d err=%v", nodeID, localUsername, sharedWorkspaceUsername, platformUID, err)
	}
}

func (s *Server) queueNodeIdentitySyncWithDelay(ctx context.Context, nodeID, localUsername string, platformUID int, sharedWorkspaceUsername string, reason string, delaySeconds int) error {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	sharedWorkspaceUsername = strings.TrimSpace(sharedWorkspaceUsername)
	if nodeID == "" || localUsername == "" || platformUID <= 0 {
		return errors.New("node_id/local_username/platform_uid 不能为空")
	}
	if sharedWorkspaceUsername != "" {
		if err := s.ensureSharedWorkspaceDirsOnControllerWithTimeout(nodeID, sharedWorkspaceUsername, platformUID, 20*time.Second); err != nil {
			log.Printf("[warn] 对齐前准备共享工作目录失败：node=%s local=%s billing=%s uid=%d err=%v", nodeID, localUsername, sharedWorkspaceUsername, platformUID, err)
		}
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:         "kill_all_processes",
		Username:     localUsername,
		DelaySeconds: delaySeconds,
		Reason:       reason + "；对齐 UID/GID 前先清理该账号进程",
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kick_ssh_user",
		Username: localUsername,
		Reason:   reason + "；对齐 UID/GID 前先断开该账号 SSH 会话",
	})
	_, err := s.store.QueueNodeAccountAction(ctx, nodeID, localUsername, sharedWorkspaceUsername, Action{
		Type:                    "create_local_account",
		Username:                localUsername,
		SharedWorkspaceUsername: sharedWorkspaceUsername,
		TargetUID:               platformUID,
		TargetPrimaryGID:        platformUID,
		Reason:                  reason,
	})
	return err
}

func (s *Server) enqueueNodeIdentitySync(nodeID, localUsername string, platformUID int, sharedWorkspaceUsername string, reason string) {
	s.enqueueNodeIdentitySyncWithDelay(nodeID, localUsername, platformUID, sharedWorkspaceUsername, reason, 0)
}

func (s *Server) enqueueHistoricalNodeIdentitySyncs(ctx context.Context) {
	nodes, err := s.store.ListNodes(ctx, 2000)
	if err != nil {
		log.Printf("[warn] 启动补偿历史映射 UID/GID 对齐失败：读取节点列表失败 err=%v", err)
		return
	}
	queued := 0
	for _, n := range nodes {
		nodeID := strings.TrimSpace(n.NodeID)
		if nodeID == "" {
			continue
		}
		localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(ctx, nodeID, 5000)
		if err != nil {
			log.Printf("[warn] 启动补偿历史映射 UID/GID 对齐失败：读取节点本地用户失败 node=%s err=%v", nodeID, err)
			continue
		}
		for _, u := range localUsers {
			if !u.MappingExists || !u.PlatformExists {
				continue
			}
			billing := strings.TrimSpace(u.PlatformUsername)
			localUsername := strings.TrimSpace(u.LocalUsername)
			if billing == "" || localUsername == "" {
				continue
			}
			platformUID, err := s.ensureBillingPlatformUID(ctx, billing)
			if err != nil {
				log.Printf("[warn] 启动补偿历史映射 UID/GID 对齐失败：读取平台 UID 失败 billing=%s node=%s local=%s err=%v", billing, nodeID, localUsername, err)
				continue
			}
			if platformUID <= 0 {
				continue
			}
			currentUID := 0
			if u.UID != nil {
				currentUID = *u.UID
			}
			currentGID := 0
			if u.PrimaryGID != nil {
				currentGID = *u.PrimaryGID
			}
			if currentUID == platformUID && currentGID == platformUID {
				continue
			}
			s.enqueueNodeIdentitySync(
				nodeID,
				localUsername,
				platformUID,
				billing,
				fmt.Sprintf("控制器启动补偿历史映射 UID/GID 对齐：billing=%s node=%s local=%s", billing, nodeID, localUsername),
			)
			queued++
		}
	}
	if queued > 0 {
		log.Printf("启动补偿历史映射 UID/GID 对齐：已入队 %d 个节点账号", queued)
	}
}

func (s *Server) enqueueBindFailureConvergenceAction(ch UserNodeBindChallenge) {
	nodeID := strings.TrimSpace(ch.NodeID)
	localUsername := strings.TrimSpace(ch.LocalUsername)
	if nodeID == "" || localUsername == "" {
		return
	}
	reason := fmt.Sprintf(
		"绑定 challenge 失败收敛：node=%s local=%s billing=%s status=%s reason=%s",
		nodeID,
		localUsername,
		strings.TrimSpace(ch.BillingUsername),
		strings.TrimSpace(ch.Status),
		strings.TrimSpace(ch.FailReason),
	)
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kill_all_processes",
		Username: localUsername,
		Reason:   reason + "；强制终止全部进程",
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kick_ssh_user",
		Username: localUsername,
		Reason:   reason + "；强制断开 SSH 会话",
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: reason + "；立即刷新 SSH 校验缓存",
	})
}

func (s *Server) sweepNodeBindFailures(ctx context.Context, nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	policy, err := s.store.GetNodeBindSecurityPolicy(ctx)
	if err != nil {
		log.Printf("[warn] 读取绑定安全策略失败：node=%s err=%v", nodeID, err)
		return
	}
	items, err := s.store.PullNodeBindFailureActions(ctx, nodeID, time.Now(), policy)
	if err != nil {
		log.Printf("[warn] 扫描绑定 challenge 失败收敛任务失败：node=%s err=%v", nodeID, err)
		return
	}
	for _, ch := range items {
		s.enqueueBindFailureConvergenceAction(ch)
	}
}

func (s *Server) nextMemoryLimitAction(nodeID, localUsername string, limitGB float64, reason string, force bool) (Action, bool) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		return Action{}, false
	}
	key := memoryLimitStateKey(nodeID, localUsername)
	s.memoryLimitMu.Lock()
	prev, hadPrev := s.memoryLimitState[key]
	if !force {
		if limitGB <= 0 && !hadPrev {
			s.memoryLimitMu.Unlock()
			return Action{}, false
		}
		if hadPrev && prev == limitGB {
			s.memoryLimitMu.Unlock()
			return Action{}, false
		}
	}
	if limitGB <= 0 {
		delete(s.memoryLimitState, key)
	} else {
		s.memoryLimitState[key] = limitGB
	}
	s.memoryLimitMu.Unlock()
	return Action{
		Type:          "set_memory_limit",
		Username:      localUsername,
		MemoryLimitGB: limitGB,
		Reason:        reason,
	}, true
}

func (s *Server) nextGPUAccessAction(nodeID, localUsername string, blocked bool, reason string, force bool) (Action, bool) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		return Action{}, false
	}
	key := quotaStateKey(nodeID, localUsername)
	s.gpuAccessMu.Lock()
	prev, hadPrev := s.gpuAccessState[key]
	if !force {
		if !blocked && !hadPrev {
			s.gpuAccessMu.Unlock()
			return Action{}, false
		}
		if hadPrev && prev == blocked {
			s.gpuAccessMu.Unlock()
			return Action{}, false
		}
	}
	if blocked {
		s.gpuAccessState[key] = true
	} else {
		delete(s.gpuAccessState, key)
	}
	s.gpuAccessMu.Unlock()
	actionType := "unblock_user"
	if blocked {
		actionType = "block_user"
	}
	return Action{
		Type:     actionType,
		Username: localUsername,
		Reason:   reason,
	}, true
}

func normalizeGPUIndices(indices []int) []int {
	set := make(map[int]struct{}, len(indices))
	for _, idx := range indices {
		if idx >= 0 {
			set[idx] = struct{}{}
		}
	}
	out := make([]int, 0, len(set))
	for idx := range set {
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

// gpuVisibilityDenyAllSignature 是「完全不可见」的状态签名。
// 取一个不可能由 gpuIndicesSignature 生成的值（后者只产出空串或数字串），
// 以便与「无限制」（空串）区分开。
const gpuVisibilityDenyAllSignature = "deny_all"

// legacyGPUDenyAllSentinelIndex 随「完全不可见」动作一并下发，使不认识 gpu_deny_all 的
// 旧版 agent 也失败关闭：旧版把空 gpu_indices 当作解除限制，但会拒绝所有不在允许集合中的
// 真实设备，而任何节点都不存在该编号的 GPU。新版 agent 在 gpu_deny_all=true 时忽略 gpu_indices。
const legacyGPUDenyAllSentinelIndex = 65535

func gpuIndicesSignature(indices []int) string {
	if len(indices) == 0 {
		return ""
	}
	parts := make([]string, 0, len(indices))
	for _, idx := range indices {
		parts = append(parts, strconv.Itoa(idx))
	}
	return strings.Join(parts, ",")
}

// nextGPUVisibilityAction 计算是否需要向节点下发可见性变更。
// denyAll=true 表示「完全不可见」；它与「解除限制」都不带 gpu_indices，
// 因此状态签名用独立的哨兵值区分，避免两者互相覆盖后静默放行。
func (s *Server) nextGPUVisibilityAction(nodeID, localUsername string, gpuIndices []int, denyAll bool, reason string, force bool) (Action, bool) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		return Action{}, false
	}
	normalized := normalizeGPUIndices(gpuIndices)
	if denyAll {
		normalized = nil
	}
	sig := gpuIndicesSignature(normalized)
	if denyAll {
		sig = gpuVisibilityDenyAllSignature
	}
	key := quotaStateKey(nodeID, localUsername)
	s.gpuVisibilityMu.Lock()
	prevSig, hadPrev := s.gpuVisibilityState[key]
	if !force {
		if sig == "" && !hadPrev {
			s.gpuVisibilityMu.Unlock()
			return Action{}, false
		}
		if hadPrev && prevSig == sig {
			s.gpuVisibilityMu.Unlock()
			return Action{}, false
		}
	}
	if sig == "" {
		delete(s.gpuVisibilityState, key)
	} else {
		s.gpuVisibilityState[key] = sig
	}
	s.gpuVisibilityMu.Unlock()
	if denyAll {
		normalized = []int{legacyGPUDenyAllSentinelIndex}
	}
	return Action{
		Type:       "set_gpu_visibility",
		Username:   localUsername,
		GPUIndices: normalized,
		GPUDenyAll: denyAll,
		Reason:     reason,
	}, true
}

func (s *Server) clearNodeCPUQuotaState(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	prefix := nodeID + "::"
	s.cpuQuotaMu.Lock()
	for k := range s.cpuQuotaState {
		if strings.HasPrefix(k, prefix) {
			delete(s.cpuQuotaState, k)
		}
	}
	s.cpuQuotaMu.Unlock()
}

func (s *Server) clearNodeMemoryLimitState(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	prefix := nodeID + "::"
	s.memoryLimitMu.Lock()
	for k := range s.memoryLimitState {
		if strings.HasPrefix(k, prefix) {
			delete(s.memoryLimitState, k)
		}
	}
	s.memoryLimitMu.Unlock()
}

func (s *Server) clearNodeGPUAccessState(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	prefix := nodeID + "::"
	s.gpuAccessMu.Lock()
	for k := range s.gpuAccessState {
		if strings.HasPrefix(k, prefix) {
			delete(s.gpuAccessState, k)
		}
	}
	s.gpuAccessMu.Unlock()
}

func (s *Server) clearNodeGPUVisibilityState(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	prefix := nodeID + "::"
	s.gpuVisibilityMu.Lock()
	for k := range s.gpuVisibilityState {
		if strings.HasPrefix(k, prefix) {
			delete(s.gpuVisibilityState, k)
		}
	}
	s.gpuVisibilityMu.Unlock()
}

func (s *Server) clearNodeRuntimePolicyState(nodeID string) {
	s.clearNodeCPUQuotaState(nodeID)
	s.clearNodeMemoryLimitState(nodeID)
	s.clearNodeGPUAccessState(nodeID)
	s.clearNodeGPUVisibilityState(nodeID)
}

// peekAgentSession 与 noteAgentSession 判断规则相同，但不修改记录。
// processMetrics 先用它判断会话是否变化，等本次上报的事务提交后再调用 noteAgentSession 记录，
// 这样被拒收（事务回滚）的上报不会改动会话状态。
func (s *Server) peekAgentSession(nodeID, sessionID string) (previous string, changed bool, firstObserved bool) {
	nodeID = strings.TrimSpace(nodeID)
	sessionID = strings.TrimSpace(sessionID)
	if nodeID == "" || sessionID == "" {
		return "", false, false
	}
	s.agentSessionMu.Lock()
	defer s.agentSessionMu.Unlock()
	previous = strings.TrimSpace(s.agentSessionState[nodeID])
	if previous == sessionID {
		return previous, false, false
	}
	return previous, previous != "", previous == ""
}

// nodeRuntimePolicySnapshot 保存某节点在内存中的运行态策略缓存（CPU 配额、内存上限、GPU 访问、GPU 可见性）。
type nodeRuntimePolicySnapshot struct {
	nodeID        string
	cpuQuota      map[string]float64
	memoryLimit   map[string]float64
	gpuAccess     map[string]bool
	gpuVisibility map[string]string
}

func copyNodeEntries[V any](src map[string]V, prefix string) map[string]V {
	out := make(map[string]V)
	for k, v := range src {
		if strings.HasPrefix(k, prefix) {
			out[k] = v
		}
	}
	return out
}

func replaceNodeEntries[V any](dst map[string]V, prefix string, entries map[string]V) {
	for k := range dst {
		if strings.HasPrefix(k, prefix) {
			delete(dst, k)
		}
	}
	for k, v := range entries {
		dst[k] = v
	}
}

// snapshotNodeRuntimePolicyState 复制某节点的运行态策略缓存，供事务失败时恢复。
func (s *Server) snapshotNodeRuntimePolicyState(nodeID string) nodeRuntimePolicySnapshot {
	nodeID = strings.TrimSpace(nodeID)
	prefix := nodeID + "::"
	snap := nodeRuntimePolicySnapshot{nodeID: nodeID}
	if nodeID == "" {
		return snap
	}
	s.cpuQuotaMu.Lock()
	snap.cpuQuota = copyNodeEntries(s.cpuQuotaState, prefix)
	s.cpuQuotaMu.Unlock()
	s.memoryLimitMu.Lock()
	snap.memoryLimit = copyNodeEntries(s.memoryLimitState, prefix)
	s.memoryLimitMu.Unlock()
	s.gpuAccessMu.Lock()
	snap.gpuAccess = copyNodeEntries(s.gpuAccessState, prefix)
	s.gpuAccessMu.Unlock()
	s.gpuVisibilityMu.Lock()
	snap.gpuVisibility = copyNodeEntries(s.gpuVisibilityState, prefix)
	s.gpuVisibilityMu.Unlock()
	return snap
}

// restoreNodeRuntimePolicyState 把某节点的运行态策略缓存恢复成快照内容。
// 上报事务回滚时，事务内生成的动作不会下发，缓存也要回到处理前，否则下一轮会误以为动作已下发。
func (s *Server) restoreNodeRuntimePolicyState(snap nodeRuntimePolicySnapshot) {
	if snap.nodeID == "" {
		return
	}
	prefix := snap.nodeID + "::"
	s.cpuQuotaMu.Lock()
	replaceNodeEntries(s.cpuQuotaState, prefix, snap.cpuQuota)
	s.cpuQuotaMu.Unlock()
	s.memoryLimitMu.Lock()
	replaceNodeEntries(s.memoryLimitState, prefix, snap.memoryLimit)
	s.memoryLimitMu.Unlock()
	s.gpuAccessMu.Lock()
	replaceNodeEntries(s.gpuAccessState, prefix, snap.gpuAccess)
	s.gpuAccessMu.Unlock()
	s.gpuVisibilityMu.Lock()
	replaceNodeEntries(s.gpuVisibilityState, prefix, snap.gpuVisibility)
	s.gpuVisibilityMu.Unlock()
}

func (s *Server) noteAgentSession(nodeID, sessionID string) (previous string, changed bool, firstObserved bool) {
	nodeID = strings.TrimSpace(nodeID)
	sessionID = strings.TrimSpace(sessionID)
	if nodeID == "" || sessionID == "" {
		return "", false, false
	}
	s.agentSessionMu.Lock()
	defer s.agentSessionMu.Unlock()
	previous = strings.TrimSpace(s.agentSessionState[nodeID])
	if previous == sessionID {
		return previous, false, false
	}
	s.agentSessionState[nodeID] = sessionID
	return previous, previous != "", previous == ""
}

func (s *Server) hasNodeRuntimePolicyState(nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return false
	}
	prefix := nodeID + "::"

	s.cpuQuotaMu.Lock()
	for k := range s.cpuQuotaState {
		if strings.HasPrefix(k, prefix) {
			s.cpuQuotaMu.Unlock()
			return true
		}
	}
	s.cpuQuotaMu.Unlock()

	s.memoryLimitMu.Lock()
	for k := range s.memoryLimitState {
		if strings.HasPrefix(k, prefix) {
			s.memoryLimitMu.Unlock()
			return true
		}
	}
	s.memoryLimitMu.Unlock()

	s.gpuAccessMu.Lock()
	for k := range s.gpuAccessState {
		if strings.HasPrefix(k, prefix) {
			s.gpuAccessMu.Unlock()
			return true
		}
	}
	s.gpuAccessMu.Unlock()

	s.gpuVisibilityMu.Lock()
	for k := range s.gpuVisibilityState {
		if strings.HasPrefix(k, prefix) {
			s.gpuVisibilityMu.Unlock()
			return true
		}
	}
	s.gpuVisibilityMu.Unlock()

	return false
}

func manualCPUQuotaReason(limit NodeUserCPULimit) string {
	base := strings.TrimSpace(limit.Reason)
	if base == "" {
		base = "管理员手动设置限速"
	}
	return fmt.Sprintf("管理员手动限速优先（%.2f%%）：%s", limit.CPUQuotaPercent, base)
}

func (s *Server) applyManualCPUQuotaOverride(
	ctx context.Context,
	nodeID string,
	localUsername string,
	targetQuota float64,
	reason string,
) (float64, string, error) {
	limit, ok, err := s.store.GetNodeUserCPULimit(ctx, nodeID, localUsername)
	if err != nil {
		return targetQuota, reason, err
	}
	if !ok || limit == nil {
		return targetQuota, reason, nil
	}
	return limit.CPUQuotaPercent, manualCPUQuotaReason(*limit), nil
}

func manualMemoryLimitReason(limit NodeUserMemoryLimit) string {
	base := strings.TrimSpace(limit.Reason)
	if base == "" {
		base = "管理员手动设置内存限制"
	}
	return fmt.Sprintf("管理员手动内存限制优先（%.2f GB）：%s", limit.MemoryLimitGB, base)
}

func (s *Server) applyManualMemoryLimitOverride(
	ctx context.Context,
	nodeID string,
	localUsername string,
	targetLimitGB float64,
	reason string,
) (float64, string, error) {
	limit, ok, err := s.store.GetNodeUserMemoryLimit(ctx, nodeID, localUsername)
	if err != nil {
		return targetLimitGB, reason, err
	}
	if !ok || limit == nil {
		return targetLimitGB, reason, nil
	}
	return limit.MemoryLimitGB, manualMemoryLimitReason(*limit), nil
}

// hasManualGPUVisibilityPolicy 判断是否存在人工可见性策略。
// 「完全不可见」的 GPUIndices 为空，只看长度会把它当成「无策略」从而恢复全可见，
// 因此必须同时检查 DenyAll。
func hasManualGPUVisibilityPolicy(limit NodeUserGPUVisibility) bool {
	return limit.DenyAll || len(normalizeGPUIndices(limit.GPUIndices)) > 0
}

func manualGPUVisibilityReason(limit NodeUserGPUVisibility) string {
	base := strings.TrimSpace(limit.Reason)
	if limit.DenyAll {
		if base == "" {
			base = "管理员手动设置 GPU 完全不可见"
		}
		return fmt.Sprintf("管理员手动 GPU 可见限制优先（完全不可见）：%s", base)
	}
	indices := normalizeGPUIndices(limit.GPUIndices)
	if len(indices) == 0 {
		return "管理员手动 GPU 可见限制优先：解除限制"
	}
	if base == "" {
		base = "管理员手动设置 GPU 可见限制"
	}
	return fmt.Sprintf("管理员手动 GPU 可见限制优先（仅可见 GPU %s）：%s", gpuIndicesSignature(indices), base)
}

func (s *Server) resolveNodeQuotaPolicyFromStatus(node NodeStatus) (enabled bool, threshold float64, limited float64, blocked float64) {
	enabled = node.PointsInterceptEnabled
	threshold = s.cfg.LimitedThreshold
	limited = s.cfg.CPULimitPercentLimited
	blocked = s.cfg.CPULimitPercentBlocked
	if node.PointsThrottleThreshold != nil {
		threshold = *node.PointsThrottleThreshold
	}
	if node.PointsLimitedCPUQuota != nil {
		limited = *node.PointsLimitedCPUQuota
	}
	if node.PointsBlockedCPUQuota != nil {
		blocked = *node.PointsBlockedCPUQuota
	}
	return
}

func (s *Server) resolveNodeMemoryPolicyFromStatus(node NodeStatus) (enabled bool, overdraftMemoryLimitGB float64) {
	enabled = node.PointsInterceptEnabled
	overdraftMemoryLimitGB = s.cfg.OverdraftMemoryLimitGB
	if node.PointsOverdraftMemoryGB != nil {
		overdraftMemoryLimitGB = *node.PointsOverdraftMemoryGB
	}
	if overdraftMemoryLimitGB < 0 {
		overdraftMemoryLimitGB = 0
	}
	return
}

func (s *Server) refreshCPUQuotaForBillingUser(ctx context.Context, billingUsername string, effectiveBalance float64, reasonPrefix string) (int, error) {
	if !s.cfg.EnableCPUControl {
		return 0, nil
	}
	billingUsername = strings.TrimSpace(billingUsername)
	if billingUsername == "" {
		return 0, errors.New("billing_username 不能为空")
	}
	targets, err := s.listBillingUserTargets(ctx, billingUsername)
	if err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		return 0, nil
	}
	nodes, err := s.store.ListNodes(ctx, 5000)
	if err != nil {
		return 0, err
	}
	nodeByID := make(map[string]NodeStatus, len(nodes))
	for _, n := range nodes {
		nodeByID[n.NodeID] = n
	}
	reasonPrefix = strings.TrimSpace(reasonPrefix)
	if reasonPrefix == "" {
		reasonPrefix = "管理员操作后重新评估 CPU 限速"
	}
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(ctx)
	if err != nil {
		return 0, err
	}
	maxOverdraftLimit := normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit)
	exclusiveByNode, err := s.store.NodeExclusiveBalancesByNode(ctx, billingUsername)
	if err != nil {
		return 0, err
	}
	globalBalance := effectiveBalance
	queued := 0
	for _, t := range targets {
		node, ok := nodeByID[t.NodeID]
		if !ok {
			continue
		}
		// 节点专属积分只在本节点上计入可用积分。
		effectiveBalance := round4(globalBalance + exclusiveByNode[t.NodeID])
		overdraftExceeded := isOverdraftExceeded(effectiveBalance, maxOverdraftLimit)
		enabled, threshold, limitedQuota, blockedQuota := s.resolveNodeQuotaPolicyFromStatus(node)
		quota := 0.0
		reason := reasonPrefix
		switch {
		case !enabled:
			quota = 0
			reason = reasonPrefix + "：节点积分拦截关闭，解除限速"
		case overdraftExceeded:
			quota = blockedQuota
			reason = fmt.Sprintf("%s：余额 %.2f 已超过每月欠费上限 %.2f，执行欠费强限速（%.2f%%）", reasonPrefix, effectiveBalance, maxOverdraftLimit, blockedQuota)
		case effectiveBalance <= threshold:
			quota = limitedQuota
			reason = fmt.Sprintf("%s：余额 %.2f<=阈值 %.2f，执行低积分限速（%.2f%%）", reasonPrefix, effectiveBalance, threshold, limitedQuota)
		default:
			quota = 0
			reason = fmt.Sprintf("%s：余额 %.2f>阈值 %.2f，解除限速", reasonPrefix, effectiveBalance, threshold)
		}
		quota, reason, err = s.applyManualCPUQuotaOverride(ctx, t.NodeID, t.LocalUsername, quota, reason)
		if err != nil {
			return queued, err
		}
		if s.enqueueCPUQuotaAction(t.NodeID, t.LocalUsername, quota, reason, true) {
			queued++
		}
	}
	return queued, nil
}

func (s *Server) refreshGPUAccessForBillingUser(ctx context.Context, billingUsername string, effectiveBalance float64, reasonPrefix string) (int, error) {
	billingUsername = strings.TrimSpace(billingUsername)
	if billingUsername == "" {
		return 0, errors.New("billing_username 不能为空")
	}
	targets, err := s.listBillingUserTargets(ctx, billingUsername)
	if err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		return 0, nil
	}
	nodes, err := s.store.ListNodes(ctx, 5000)
	if err != nil {
		return 0, err
	}
	nodeByID := make(map[string]NodeStatus, len(nodes))
	for _, n := range nodes {
		nodeByID[n.NodeID] = n
	}
	reasonPrefix = strings.TrimSpace(reasonPrefix)
	if reasonPrefix == "" {
		reasonPrefix = "管理员操作后重新评估 GPU 可见性"
	}
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(ctx)
	if err != nil {
		return 0, err
	}
	maxOverdraftLimit := normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit)
	exclusiveByNode, err := s.store.NodeExclusiveBalancesByNode(ctx, billingUsername)
	if err != nil {
		return 0, err
	}

	queued := 0
	for _, t := range targets {
		node, ok := nodeByID[t.NodeID]
		if !ok {
			continue
		}
		// 节点专属积分只在本节点上计入可用积分。
		nodeBalance := round4(effectiveBalance + exclusiveByNode[t.NodeID])
		blocked := isOverdraftExceeded(nodeBalance, maxOverdraftLimit)
		reason := fmt.Sprintf(
			"%s：余额 %.2f 未超过欠费上限 %.2f，恢复 GPU 可见性",
			reasonPrefix,
			nodeBalance,
			maxOverdraftLimit,
		)
		if blocked {
			reason = fmt.Sprintf(
				"%s：余额 %.2f 已超过每月欠费上限 %.2f（欠费阈值 %.2f），加入欠费 GPU 限制组并隐藏 GPU",
				reasonPrefix,
				nodeBalance,
				maxOverdraftLimit,
				killAllProcessBalanceThreshold(maxOverdraftLimit),
			)
		}
		if !node.PointsInterceptEnabled {
			blocked = false
			reason = reasonPrefix + "：节点积分拦截关闭，恢复 GPU 可见性"
		}
		targetQueued := false
		action, ok := s.nextGPUAccessAction(t.NodeID, t.LocalUsername, blocked, reason, true)
		if ok {
			s.enqueueNodeAction(t.NodeID, action)
			targetQueued = true
		}
		if targetQueued {
			queued++
		}
	}
	return queued, nil
}

func (s *Server) queuePointsInterceptDisabledResets(
	nodeID string,
	locals []string,
	manualCPULimits map[string]NodeUserCPULimit,
	manualMemoryLimits map[string]NodeUserMemoryLimit,
	manualGPUVisibility map[string]NodeUserGPUVisibility,
	reasonPrefix string,
) []Action {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil
	}
	candidates := make([]string, 0, len(locals)+len(manualCPULimits)+len(manualMemoryLimits)+len(manualGPUVisibility))
	candidates = append(candidates, locals...)
	for local := range manualCPULimits {
		candidates = append(candidates, local)
	}
	for local := range manualMemoryLimits {
		candidates = append(candidates, local)
	}
	for local := range manualGPUVisibility {
		candidates = append(candidates, local)
	}
	if len(candidates) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(candidates))
	actions := make([]Action, 0, len(candidates)*4)
	for _, raw := range candidates {
		local := strings.TrimSpace(raw)
		if local == "" || strings.EqualFold(local, "root") {
			continue
		}
		if _, ok := seen[local]; ok {
			continue
		}
		seen[local] = struct{}{}
		if action, ok := s.nextGPUAccessAction(nodeID, local, false, reasonPrefix+"：节点积分拦截关闭，恢复 GPU 可见性", false); ok {
			actions = append(actions, action)
		}
		if manualGPU, hasManualGPU := manualGPUVisibility[local]; hasManualGPU && hasManualGPUVisibilityPolicy(manualGPU) {
			if action, ok := s.nextGPUVisibilityAction(nodeID, local, manualGPU.GPUIndices, manualGPU.DenyAll, manualGPUVisibilityReason(manualGPU), false); ok {
				actions = append(actions, action)
			}
		} else {
			if action, ok := s.nextGPUVisibilityAction(nodeID, local, nil, false, reasonPrefix+"：节点积分拦截关闭，恢复 GPU 全可见", false); ok {
				actions = append(actions, action)
			}
		}
		if s.cfg.EnableCPUControl {
			if _, hasManualCPU := manualCPULimits[local]; !hasManualCPU {
				if action, ok := s.nextCPUQuotaAction(nodeID, local, 0, reasonPrefix+"：节点积分拦截关闭，解除 CPU 限制", false); ok {
					actions = append(actions, action)
				}
			}
		}
		if _, hasManualMemory := manualMemoryLimits[local]; !hasManualMemory {
			if action, ok := s.nextMemoryLimitAction(nodeID, local, 0, reasonPrefix+"：节点积分拦截关闭，解除内存限额", false); ok {
				actions = append(actions, action)
			}
		}
	}
	return actions
}

func (s *Server) refreshMemoryLimitForBillingUser(ctx context.Context, billingUsername string, effectiveBalance float64, reasonPrefix string) (int, error) {
	billingUsername = strings.TrimSpace(billingUsername)
	if billingUsername == "" {
		return 0, errors.New("billing_username 不能为空")
	}
	targets, err := s.listBillingUserTargets(ctx, billingUsername)
	if err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		return 0, nil
	}
	nodes, err := s.store.ListNodes(ctx, 5000)
	if err != nil {
		return 0, err
	}
	nodeByID := make(map[string]NodeStatus, len(nodes))
	for _, n := range nodes {
		nodeByID[n.NodeID] = n
	}
	reasonPrefix = strings.TrimSpace(reasonPrefix)
	if reasonPrefix == "" {
		reasonPrefix = "管理员操作后重新评估内存限额"
	}
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(ctx)
	if err != nil {
		return 0, err
	}
	maxOverdraftLimit := normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit)
	exclusiveByNode, err := s.store.NodeExclusiveBalancesByNode(ctx, billingUsername)
	if err != nil {
		return 0, err
	}
	globalBalance := effectiveBalance
	queued := 0
	for _, t := range targets {
		node, ok := nodeByID[t.NodeID]
		if !ok {
			continue
		}
		// 节点专属积分只在本节点上计入可用积分。
		effectiveBalance := round4(globalBalance + exclusiveByNode[t.NodeID])
		overdraftExceeded := isOverdraftExceeded(effectiveBalance, maxOverdraftLimit)
		nodePolicyEnabled, effectiveMemoryLimitGB := s.resolveNodeMemoryPolicyFromStatus(node)
		targetLimitGB := 0.0
		actionReason := reasonPrefix + "：节点积分拦截关闭，解除内存限额"
		switch {
		case !nodePolicyEnabled:
			targetLimitGB = 0
		case overdraftExceeded && effectiveMemoryLimitGB > 0:
			targetLimitGB = effectiveMemoryLimitGB
			actionReason = fmt.Sprintf("%s：余额 %.2f 已超过每月欠费上限 %.2f，内存上限设为 %.2f GB", reasonPrefix, effectiveBalance, maxOverdraftLimit, targetLimitGB)
		default:
			targetLimitGB = 0
			actionReason = fmt.Sprintf("%s：余额 %.2f 未超过每月欠费上限 %.2f，解除内存限额", reasonPrefix, effectiveBalance, maxOverdraftLimit)
		}
		targetLimitGB, actionReason, err = s.applyManualMemoryLimitOverride(ctx, t.NodeID, t.LocalUsername, targetLimitGB, actionReason)
		if err != nil {
			return queued, err
		}
		action, ok := s.nextMemoryLimitAction(t.NodeID, t.LocalUsername, targetLimitGB, actionReason, true)
		if !ok {
			continue
		}
		s.enqueueNodeAction(t.NodeID, action)
		queued++
	}
	return queued, nil
}

func (s *Server) Router() *gin.Engine {
	return s.RouterWeb()
}

func (s *Server) RouterWeb() *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/readyz", s.handleReadiness)
	// /metrics 只暴露聚合计数器（无用户名/主机名），但默认仍要求鉴权：
	// 采集端使用 `Authorization: Bearer <admin_token>` 或 `X-Agent-Token`。
	r.GET("/metrics", s.authOperator(), func(c *gin.Context) {
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.String(http.StatusOK, s.metr.render())
	})

	api := r.Group("/api")
	api.GET("/public/settings", s.handlePublicSettings)
	api.GET("/auth/me", s.handleAuthMe)
	api.GET("/auth/login/captcha", s.handleAuthLoginCaptcha)
	api.POST("/auth/login", s.handleAuthLogin)
	api.POST("/auth/logout", s.handleAuthLogout)
	api.GET("/auth/2fa", s.authSession(), s.handleAuthTwoFactorStatus)
	api.POST("/auth/2fa/setup", s.authSession(), s.handleAuthTwoFactorSetupBegin)
	api.POST("/auth/2fa/enable", s.authSession(), s.handleAuthTwoFactorEnable)
	api.POST("/auth/2fa/disable", s.authSession(), s.handleAuthTwoFactorDisable)
	// 通行密钥：管理接口走会话 + CSRF；登录接口公开（不需要 CSRF，完成请求校验同源 Origin）。
	api.GET("/auth/passkeys", s.authSession(), s.handleAuthPasskeysList)
	api.POST("/auth/passkeys/register/begin", s.authSession(), s.handleAuthPasskeyRegisterBegin)
	api.POST("/auth/passkeys/register/finish", s.authSession(), s.handleAuthPasskeyRegisterFinish)
	api.PATCH("/auth/passkeys/:id", s.authSession(), s.handleAuthPasskeyRename)
	api.DELETE("/auth/passkeys/:id", s.authSession(), s.handleAuthPasskeyDelete)
	api.POST("/auth/passkeys/login/begin", s.handleAuthPasskeyLoginBegin)
	api.POST("/auth/passkeys/login/finish", s.handleAuthPasskeyLoginFinish)
	api.POST("/auth/register", s.handleAuthRegister)
	api.GET("/auth/register/captcha", s.handleAuthRegisterCaptcha)
	api.GET("/auth/register/check", s.handleAuthRegisterCheck)
	api.GET("/auth/register/verify", s.handleAuthRegisterVerify)
	api.POST("/auth/forgot-password", s.handleAuthForgotPassword)
	api.POST("/auth/reset-password", s.handleAuthResetPassword)
	api.POST("/auth/change-password", s.authSession(), s.handleAuthChangePassword)
	api.GET("/announcements", s.handleAnnouncementsList)
	api.GET("/announcements/:id/attachment", s.handleAnnouncementAttachmentDownload)
	api.GET("/guideline", s.handleUserGuidelineGet)
	api.POST("/tools/provision/decrypt", s.authSession(), s.handleToolProvisionDecrypt)

	api.GET("/users/:username/balance", s.authSelfOrOperator(), s.handleBalance)
	api.GET("/users/:username/usage", s.authSelfOrOperator(), s.handleUserUsage)
	api.POST("/users/:username/recharge", s.authAdmin(), s.requirePlatformUsersPermission(), s.handleRecharge)

	user := api.Group("/user")
	user.Use(s.authSession())
	user.GET("/me", s.handleUserMe)
	user.GET("/me/balance", s.handleUserMyBalance)
	user.GET("/me/points-increments", s.handleUserMyPointsIncrements)
	user.GET("/me/usage", s.handleUserMyUsage)
	user.PUT("/me/profile", s.handleUserMyProfileUpdate)
	user.GET("/me/profile-change-requests", s.handleUserMyProfileChangeRequests)
	user.GET("/accounts", s.handleUserAccountsList)
	user.GET("/provision-messages", s.handleUserProvisionMessagesList)
	user.POST("/provision-messages/:id/decrypt-start", s.handleUserProvisionMessageDecryptStart)
	user.POST("/accounts", s.handleUserAccountsUpsert)
	user.PUT("/accounts", s.handleUserAccountsUpdate)
	user.DELETE("/accounts", s.handleUserAccountsDelete)
	user.GET("/requests", s.handleUserRequestsList)
	user.POST("/requests/bind", s.handleUserBindRequestsCreate)
	user.POST("/requests/open", s.handleUserOpenRequestCreate)
	// 我的节点看板、占卡声明、同节点约卡请求与积分申请（见 user_workspace.go）。
	s.registerUserWorkspaceRoutes(user)

	admin := api.Group("/admin")
	admin.Use(s.authAdmin())
	admin.GET("/setup", s.requireSuperAdmin(), s.handleAdminSetupGet)
	admin.POST("/setup", s.requireSuperAdmin(), s.handleAdminSetupSave)
	admin.POST("/bootstrap", s.requireSuperAdmin(), s.handleAdminBootstrap)
	admin.GET("/users", s.requirePlatformUsersPermission(), s.handleAdminUsers)
	admin.GET("/users/details", s.requirePlatformUsersPermission(), s.handleAdminUserDetails)
	admin.GET("/users/export.csv", s.requirePlatformUsersPermission(), s.handleAdminUsersExportCSV)
	admin.POST("/users/import.csv", s.requirePlatformUsersPermission(), s.handleAdminUsersImportCSV)
	admin.GET("/users/deleted", s.requirePlatformUsersPermission(), s.handleAdminDeletedUsers)
	admin.GET("/users/duplicates", s.requirePlatformUsersPermission(), s.handleAdminUserDuplicates)
	admin.GET("/users/:username/profile", s.requirePlatformUsersOrPointsUsersPermission(), s.handleAdminUserProfile)
	admin.POST("/users/:username/2fa/enable", s.requireSuperAdmin(), s.handleAdminUserTwoFactorEnable)
	admin.POST("/users/:username/2fa/disable", s.requireSuperAdmin(), s.handleAdminUserTwoFactorDisable)
	admin.POST("/users/:username/block", s.requirePlatformUsersPermission(), s.handleAdminUserBlock)
	admin.POST("/users/:username/unblock", s.requirePlatformUsersPermission(), s.handleAdminUserUnblock)
	admin.POST("/users/:username/delete", s.requirePlatformUsersPermission(), s.handleAdminUserDelete)
	admin.POST("/users/:username/archive", s.requirePlatformUsersPermission(), s.handleAdminUserDelete)
	admin.POST("/users/:username/remove", s.requirePlatformUsersPermission(), s.handleAdminUserDelete)
	admin.POST("/users/deleted/:id/restore", s.requirePlatformUsersPermission(), s.handleAdminDeletedUserRestore)
	admin.GET("/users/graduation-due", s.requirePlatformUsersPermission(), s.handleAdminGraduationDueUsers)
	admin.GET("/users/graduation-due/export.csv", s.requirePlatformUsersPermission(), s.handleAdminGraduationDueUIDsExportCSV)
	admin.GET("/me/profile", s.handleAdminMyProfileGet)
	admin.PUT("/me/profile", s.handleAdminMyProfileSet)
	admin.POST("/users/graduation-reminders/send", s.requirePlatformUsersPermission(), s.handleAdminGraduationRemindersSend)
	admin.GET("/prices", s.requireSuperAdmin(), s.handleAdminPrices)
	admin.POST("/prices", s.requireSuperAdmin(), s.handleAdminSetPrice)
	admin.GET("/requests", s.requireReviewPermission(), s.handleAdminRequestsList)
	admin.GET("/navigation-summary", s.requireReviewOrPointsUsersPermission(), s.handleAdminNavigationSummary)
	admin.GET("/registration-requests/overview", s.requireReviewPermission(), s.handleAdminRegistrationRequestsOverview)
	admin.POST("/registration-requests/:id/approve", s.requireReviewPermission(), s.handleAdminRegistrationRequestApprove)
	admin.POST("/registration-requests/:id/reject", s.requireReviewPermission(), s.handleAdminRegistrationRequestReject)
	admin.POST("/registration-requests/:id/ignore", s.requireReviewPermission(), s.handleAdminRegistrationRequestIgnore)
	admin.GET("/register-security/policy", s.requireReviewPermission(), s.handleAdminRegisterSecurityPolicy)
	admin.GET("/register-security/events", s.requireReviewPermission(), s.handleAdminRegisterSecurityEvents)
	admin.GET("/register-security/disposable-domains", s.requireReviewPermission(), s.handleAdminDisposableEmailDomainsList)
	admin.POST("/register-security/disposable-domains", s.requireReviewPermission(), s.handleAdminDisposableEmailDomainsUpsert)
	admin.DELETE("/register-security/disposable-domains/:domain", s.requireReviewPermission(), s.handleAdminDisposableEmailDomainsDelete)
	admin.POST("/requests/:id/approve", s.requireReviewPermission(), s.handleAdminRequestApprove)
	admin.POST("/requests/:id/reject", s.requireReviewPermission(), s.handleAdminRequestReject)
	admin.POST("/requests/:id/reopen", s.requireReviewPermission(), s.handleAdminRequestReopen)
	admin.POST("/requests/batch-review", s.requireReviewPermission(), s.handleAdminRequestsBatchReview)
	admin.GET("/profile-change-requests", s.requireReviewPermission(), s.handleAdminProfileChangeRequestsList)
	admin.POST("/profile-change-requests/:id/approve", s.requireReviewPermission(), s.handleAdminProfileChangeApprove)
	admin.POST("/profile-change-requests/:id/reject", s.requireReviewPermission(), s.handleAdminProfileChangeReject)
	admin.POST("/announcements", s.requireSuperAdmin(), s.handleAnnouncementCreate)
	admin.DELETE("/announcements/:id", s.requireSuperAdmin(), s.handleAnnouncementDelete)
	admin.GET("/notes", s.requireSuperAdmin(), s.handleAdminNotesList)
	admin.POST("/notes", s.requireSuperAdmin(), s.handleAdminNotesCreate)
	admin.PUT("/notes/:id", s.requireSuperAdmin(), s.handleAdminNotesUpdate)
	admin.DELETE("/notes/:id", s.requireSuperAdmin(), s.handleAdminNotesDelete)
	admin.GET("/usage", s.requireSuperAdmin(), s.handleAdminUsage)
	admin.GET("/usage/days", s.requireSuperAdmin(), s.handleAdminUsageDays)
	admin.GET("/usage/range-estimate", s.requireSuperAdmin(), s.handleAdminUsageRangeEstimate)
	admin.GET("/usage/retention", s.requireSuperAdmin(), s.handleAdminUsageRetentionGet)
	admin.POST("/usage/retention", s.requireSuperAdmin(), s.handleAdminUsageRetentionSet)
	admin.POST("/usage/delete-range", s.requireSuperAdmin(), s.handleAdminUsageDeleteRange)
	admin.GET("/nodes", s.requireNodesPermission(), s.handleAdminNodes)
	admin.GET("/node-monitor", s.requireSuperAdmin(), s.handleAdminNodeMonitor)
	admin.GET("/power-racks", s.requireSuperAdmin(), s.handleAdminPowerRacksOverview)
	admin.POST("/power-racks", s.requireSuperAdmin(), s.handleAdminPowerRackUpsert)
	admin.DELETE("/power-racks/:code", s.requireSuperAdmin(), s.handleAdminPowerRackDelete)
	admin.POST("/power-racks/:code/nodes", s.requireSuperAdmin(), s.handleAdminPowerRackNodeUpsert)
	admin.DELETE("/power-racks/:code/nodes/:node_id", s.requireSuperAdmin(), s.handleAdminPowerRackNodeDelete)
	admin.GET("/nodes/:id/detail", s.requireNodesPermission(), s.handleAdminNodeDetail)
	admin.GET("/nodes/:id/security-events", s.requireNodesPermission(), s.handleAdminNodeSecurityEvents)
	admin.POST("/nodes/:id/ssh-guard", s.requireNodesModifyPermission(), s.handleAdminNodeSSHGuardSet)
	admin.GET("/nodes/:id/points-intercept", s.requireNodesPermission(), s.handleAdminNodePointsInterceptGet)
	admin.POST("/nodes/:id/points-intercept", s.requireNodesModifyPermission(), s.handleAdminNodePointsInterceptSet)
	admin.GET("/nodes/:id/disk-quota", s.requireNodesPermission(), s.handleAdminNodeDiskQuotaGet)
	admin.POST("/nodes/:id/disk-quota", s.requireNodesModifyPermission(), s.handleAdminNodeDiskQuotaSet)
	admin.POST("/nodes/:id/disk-quota/apply", s.requireNodesModifyPermission(), s.handleAdminNodeDiskQuotaApply)
	admin.GET("/nodes/:id/cpu-limits", s.requireNodesPermission(), s.handleAdminNodeCPULimits)
	admin.POST("/nodes/:id/cpu-limits", s.requireNodesModifyPermission(), s.handleAdminNodeCPULimitUpsert)
	admin.DELETE("/nodes/:id/cpu-limits", s.requireNodesModifyPermission(), s.handleAdminNodeCPULimitDelete)
	admin.GET("/nodes/:id/memory-limits", s.requireNodesPermission(), s.handleAdminNodeMemoryLimits)
	admin.POST("/nodes/:id/memory-limits", s.requireNodesModifyPermission(), s.handleAdminNodeMemoryLimitUpsert)
	admin.DELETE("/nodes/:id/memory-limits", s.requireNodesModifyPermission(), s.handleAdminNodeMemoryLimitDelete)
	admin.GET("/nodes/:id/gpu-visibility", s.requireNodesPermission(), s.handleAdminNodeGPUVisibilityGet)
	admin.POST("/nodes/:id/gpu-visibility", s.requireNodesModifyPermission(), s.handleAdminNodeGPUVisibilityUpsert)
	admin.DELETE("/nodes/:id/gpu-visibility", s.requireNodesModifyPermission(), s.handleAdminNodeGPUVisibilityDelete)
	admin.GET("/gpu-visibility", s.requireNodesPermission(), s.handleAdminGPUVisibility)
	admin.GET("/nodes/:id/price", s.requireNodesPermission(), s.handleAdminNodePriceGet)
	admin.POST("/nodes/:id/price", s.requireNodesModifyPermission(), s.handleAdminNodePriceSet)
	admin.GET("/nodes/:id/ssh-exclusive", s.requireNodesPermission(), s.handleAdminNodeSSHExclusiveGet)
	admin.POST("/nodes/:id/ssh-exclusive", s.requireNodesModifyPermission(), s.handleAdminNodeSSHExclusiveSet)
	admin.GET("/nodes/:id/view-access", s.requireNodesPermission(), s.handleAdminNodeViewAccessGet)
	admin.POST("/nodes/:id/view-access", s.requireNodesModifyPermission(), s.handleAdminNodeViewAccessSet)
	admin.GET("/nodes/:id/ssh-user/:username/platform", s.requireNodesPermission(), s.handleAdminNodeSSHUserPlatform)
	admin.POST("/nodes/:id/sync-now", s.requireNodesModifyPermission(), s.handleAdminNodeSyncNow)
	admin.POST("/nodes/:id/ssh/disconnect-user", s.requireNodesModifyPermission(), s.handleAdminNodeDisconnectSSHUser)
	admin.POST("/nodes/:id/ssh/disconnect-all", s.requireNodesModifyPermission(), s.handleAdminNodeDisconnectAllSSH)
	admin.POST("/nodes/:id/processes/kill-all-users", s.requireNodesModifyPermission(), s.handleAdminNodeKillAllUserProcesses)
	admin.POST("/nodes/:id/processes/kill-user", s.requireNodesModifyPermission(), s.handleAdminNodeKillUserProcesses)
	admin.GET("/ha/status", s.requireSuperAdmin(), s.handleAdminHAStatus)
	admin.GET("/backup/status", s.requireSuperAdmin(), s.handleAdminBackupStatus)
	admin.GET("/ha/sync/config", s.requireSuperAdmin(), s.handleAdminHASyncConfigGet)
	admin.POST("/ha/sync/config", s.requireSuperAdmin(), s.handleAdminHASyncConfigSet)
	admin.GET("/ha/sync/runs", s.requireSuperAdmin(), s.handleAdminHASyncRuns)
	admin.POST("/ha/sync/now", s.requireSuperAdmin(), s.handleAdminHASyncNow)
	admin.POST("/ha/failover/activate", s.requireSuperAdmin(), s.handleAdminHAFailoverActivate)
	admin.GET("/usage/export.csv", s.requireSuperAdmin(), s.handleAdminUsageExportCSV)
	admin.GET("/mail/settings", s.requireSuperAdmin(), s.handleAdminMailSettingsGet)
	admin.POST("/mail/settings", s.requireSuperAdmin(), s.handleAdminMailSettingsSet)
	admin.POST("/mail/test", s.requireSuperAdmin(), s.handleAdminMailTest)
	admin.POST("/mail/send", s.requireSuperAdmin(), s.handleAdminMailSend)
	admin.GET("/guideline", s.requireSuperAdmin(), s.handleAdminGuidelineGet)
	admin.POST("/guideline", s.requireSuperAdmin(), s.handleAdminGuidelineSet)
	admin.GET("/accounts", s.requireSuperAdmin(), s.handleAdminAccountsList)
	admin.GET("/accounts/not-ready", s.requireSuperAdmin(), s.handleAdminAccountsNotReadyList)
	admin.GET("/accounts/bind-policy", s.requireSuperAdmin(), s.handleAdminBindPolicyGet)
	admin.POST("/accounts/bind-policy", s.requireSuperAdmin(), s.handleAdminBindPolicySet)
	admin.GET("/accounts/bind-cooldowns", s.requireSuperAdmin(), s.handleAdminBindCooldownsList)
	admin.POST("/accounts/bind-cooldowns/unfreeze", s.requireSuperAdmin(), s.handleAdminBindCooldownUnfreeze)
	admin.GET("/accounts/mapping-risks", s.requireSuperAdmin(), s.handleAdminAccountMappingRisks)
	admin.POST("/accounts/mapping-risks/clear", s.requireSuperAdmin(), s.handleAdminAccountMappingRiskClear)
	admin.GET("/accounts/provision-logs", s.requireSuperAdmin(), s.handleAdminAccountProvisionLogs)
	admin.GET("/accounts/unbind-records", s.requirePlatformUsersPermission(), s.handleAdminUnbindRecordsList)
	admin.POST("/accounts/unbind-request", s.requirePlatformUsersPermission(), s.handleAdminAccountUnbindRequestCreate)
	admin.GET("/cpu-limits", s.requireSuperAdmin(), s.handleAdminCPULimits)
	admin.GET("/memory-limits", s.requireSuperAdmin(), s.handleAdminMemoryLimits)
	admin.POST("/accounts", s.requireSuperAdmin(), s.handleAdminAccountsUpsert)
	admin.POST("/accounts/provision", s.requireSuperAdmin(), s.handleAdminAccountProvision)
	admin.POST("/accounts/disable", s.requirePlatformUsersPermission(), s.handleAdminAccountDisable)
	admin.POST("/accounts/enable", s.requirePlatformUsersPermission(), s.handleAdminAccountEnable)
	admin.PUT("/accounts", s.requireSuperAdmin(), s.handleAdminAccountsUpdate)
	admin.DELETE("/accounts", s.requireSuperAdmin(), s.handleAdminAccountsDelete)
	admin.GET("/whitelist", s.requirePlatformUsersPermission(), s.handleAdminWhitelistList)
	admin.POST("/whitelist", s.requireSuperAdmin(), s.handleAdminWhitelistUpsert)
	admin.DELETE("/whitelist", s.requireSuperAdmin(), s.handleAdminWhitelistDelete)
	admin.GET("/blacklist", s.requirePlatformUsersPermission(), s.handleAdminBlacklistList)
	admin.POST("/blacklist", s.requirePlatformUsersPermission(), s.handleAdminBlacklistUpsert)
	admin.DELETE("/blacklist", s.requirePlatformUsersPermission(), s.handleAdminBlacklistDelete)
	admin.GET("/exemptions", s.requirePlatformUsersPermission(), s.handleAdminExemptionsList)
	admin.POST("/exemptions", s.requireSuperAdmin(), s.handleAdminExemptionsUpsert)
	admin.DELETE("/exemptions", s.requireSuperAdmin(), s.handleAdminExemptionsDelete)
	admin.GET("/temporary-users", s.requirePlatformUsersPermission(), s.handleAdminTemporaryUsersList)
	admin.POST("/temporary-users", s.requireSuperAdmin(), s.handleAdminTemporaryUsersUpsert)
	admin.DELETE("/temporary-users", s.requireSuperAdmin(), s.handleAdminTemporaryUsersDelete)
	admin.GET("/power-users", s.requireSuperAdmin(), s.handleAdminPowerUsersList)
	admin.POST("/power-users", s.requireSuperAdmin(), s.handleAdminPowerUsersCreate)
	admin.POST("/power-users/promote", s.requireSuperAdmin(), s.handleAdminPowerUsersPromote)
	admin.PUT("/power-users/:username/permissions", s.requireSuperAdmin(), s.handleAdminPowerUsersUpdatePermissions)
	admin.POST("/power-users/:username/demote", s.requireSuperAdmin(), s.handleAdminPowerUsersDemote)
	admin.DELETE("/power-users/:username", s.requireSuperAdmin(), s.handleAdminPowerUsersDelete)
	admin.GET("/stats/users", s.requireBoardPermission(), s.handleAdminStatsUsers)
	admin.GET("/stats/platform-users", s.requireBoardPermission(), s.handleAdminStatsPlatformUsers)
	admin.GET("/stats/platform-users/:username/nodes", s.requireBoardPermission(), s.handleAdminStatsPlatformUserNodes)
	admin.GET("/stats/daily", s.requireBoardPermission(), s.handleAdminStatsDaily)
	admin.GET("/stats/monthly", s.requireBoardPermission(), s.handleAdminStatsMonthly)
	admin.GET("/stats/recharges", s.requireBoardPermission(), s.handleAdminStatsRecharges)
	admin.GET("/points/users", s.requirePointsUsersPermission(), s.handleAdminPointsUsers)
	admin.GET("/points/records", s.requirePointsRecordsPermission(), s.handleAdminPointsRecords)
	admin.POST("/points/adjust", s.requirePointsUsersPermission(), s.handleAdminPointsAdjust)
	s.registerAdminPointsRequestRoutes(admin)
	admin.POST("/points/batch-grant", s.requirePointsBatchAllPermission(), s.handleAdminPointsBatchGrant)
	admin.POST("/points/batch-adjust-users", s.requirePointsBatchFilteredPermission(), s.handleAdminPointsBatchAdjustUsers)
	admin.POST("/points/batch-set-users", s.requirePointsBatchFilteredPermission(), s.handleAdminPointsBatchSetUsers)
	admin.GET("/points/special-rules", s.requirePointsSpecialRulesPermission(), s.handleAdminPointsSpecialRulesList)
	admin.POST("/points/special-rules", s.requirePointsSpecialRulesPermission(), s.handleAdminPointsSpecialRulesUpsert)
	admin.DELETE("/points/special-rules/:username", s.requirePointsSpecialRulesPermission(), s.handleAdminPointsSpecialRulesDelete)
	admin.GET("/points/monthly-config", s.requirePointsMonthlyPermission(), s.handleAdminPointsMonthlyConfigGet)
	admin.POST("/points/monthly-config", s.requirePointsMonthlyPermission(), s.handleAdminPointsMonthlyConfigSet)
	admin.GET("/points/monthly-reset/status", s.requirePointsMonthlyPermission(), s.handleAdminPointsMonthlyResetStatus)
	admin.POST("/points/monthly-reset", s.requirePointsMonthlyPermission(), s.handleAdminPointsMonthlyReset)

	// 兼容单端口部署：未启用 internal_listen_addr 时，Agent/Registry/HA 内部接口仍挂在 /api 下。
	// 启用 internal 独立端口后，这些接口仅在 RouterInternal 暴露。
	if strings.TrimSpace(s.cfg.InternalListenAddr) == "" {
		s.registerInternalAPIRoutes(api)
	}

	s.maybeServeWeb(r)
	return r
}

// handleAdminNavigationSummary 返回导航栏待办数。调用方只拿到自己有权限处理的计数，其余为 0：
// 注册 / 资料审核需审核权限，开通 / 解绑仅限管理员，积分申请需“积分用户管理”权限。
func (s *Server) handleAdminNavigationSummary(c *gin.Context) {
	ctx := c.Request.Context()
	registrationPending := int64(0)
	profilePending := int64(0)
	if canReviewRequests(c) {
		registrationPending = s.queryCount(ctx, `SELECT COUNT(1) FROM registration_requests WHERE status='pending'`)
		profilePending = s.queryCount(ctx, `SELECT COUNT(1) FROM profile_change_requests WHERE status='pending'`)
	}
	openPending := int64(0)
	unbindPending := int64(0)
	if strings.TrimSpace(c.GetString("auth_role")) == "admin" {
		openPending = s.queryCount(ctx, `SELECT COUNT(1) FROM user_requests WHERE status='pending' AND request_type='open'`)
		unbindPending = s.queryCount(ctx, `SELECT COUNT(1) FROM user_requests WHERE status='pending' AND request_type='unbind'`)
	}
	pointsRequestPending := int64(0)
	if canReviewPointsRequests(c) {
		pointsRequestPending = s.queryCount(ctx, `SELECT COUNT(1) FROM points_requests WHERE status='pending'`)
	}
	c.JSON(http.StatusOK, gin.H{
		"review_pending":         registrationPending + profilePending,
		"registration_pending":   registrationPending,
		"profile_pending":        profilePending,
		"open_pending":           openPending,
		"unbind_pending":         unbindPending,
		"points_request_pending": pointsRequestPending,
	})
}

func (s *Server) RouterInternal() *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/readyz", s.handleReadiness)

	api := r.Group("/api")
	s.registerInternalAPIRoutes(api)
	return r
}

func (s *Server) registerInternalAPIRoutes(api *gin.RouterGroup) {
	if api == nil {
		return
	}
	api.POST("/registry/bind-claim", s.handleRegistryBindClaim)
	nodeInternal := api.Group("")
	nodeInternal.Use(s.authNodeAgent())
	nodeInternal.POST("/metrics", s.handleMetrics)
	nodeInternal.GET("/node/actions", s.handleNodeActions)
	nodeInternal.POST("/node/actions/:id/result", s.handleNodeActionResult)
	nodeInternal.GET("/registry/resolve", s.handleRegistryResolve)
	nodeInternal.GET("/registry/nodes/:node_id/guard-state", s.handleRegistryNodeGuardState)
	nodeInternal.GET("/registry/nodes/:node_id/users.txt", s.handleRegistryNodeUsersTxt)
	nodeInternal.GET("/registry/nodes/:node_id/blocked.txt", s.handleRegistryNodeBlockedUsersTxt)
	nodeInternal.GET("/registry/nodes/:node_id/exempt.txt", s.handleRegistryNodeExemptUsersTxt)

	globalInternal := api.Group("")
	globalInternal.Use(s.authHA())
	globalInternal.GET("/ha/status", s.handleHAStatus)
}

func (s *Server) handleReadiness(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.PingContext(ctx); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "database": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "database": true})
}

func constantTimeTokenEqual(got string, want string) bool {
	got = strings.TrimSpace(got)
	want = strings.TrimSpace(want)
	if got == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) authHA() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !constantTimeTokenEqual(c.GetHeader("X-HA-Token"), s.cfg.HAToken) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}

func (s *Server) authSession() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.cfg.SessionHours == 0 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		secret := strings.TrimSpace(s.cfg.AuthSecret)
		cookie, err := c.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(cookie) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		p, err := verifySession(secret, cookie, time.Now())
		if err != nil || strings.TrimSpace(p.Username) == "" || strings.TrimSpace(p.Role) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		role, perms, ok, err := s.store.ResolveSessionRolePerms(c.Request.Context(), p.Username)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set("auth_user", p.Username)
		c.Set("auth_role", role)
		c.Set("auth_perms", perms)
		c.Set("csrf", p.Nonce)

		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead && c.Request.Method != http.MethodOptions {
			want := p.Nonce
			got := strings.TrimSpace(c.GetHeader("X-CSRF-Token"))
			if want == "" || got == "" || !constantTimeTokenEqual(got, want) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_required"})
				return
			}
		}
		c.Next()
	}
}

func (s *Server) authAgent() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := strings.TrimSpace(c.GetHeader("X-Agent-Token"))
		if tok == "" || !s.validAgentToken(tok) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}

func (s *Server) authNodeAgent() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := strings.TrimSpace(c.GetHeader("X-Agent-Token"))
		if tok == "" || !s.validKnownAgentToken(tok) {
			s.recordAgentAuthFailure(c, s.classifyAgentAuthFailure(tok, ""), c.Param("node_id"))
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}

// 说明：所有 token 比较统一走 constantTimeTokenEqual，避免逐字节短路比较泄漏时序信息。
// 候选集合（legacy / 每节点 token）逐项比较，不因命中位置提前返回。
func (s *Server) validAgentToken(tok string) bool {
	if tok == "" {
		return false
	}
	matched := constantTimeTokenEqual(tok, s.cfg.AgentToken)
	for _, legacy := range s.cfg.AgentLegacyTokens {
		if constantTimeTokenEqual(tok, legacy) {
			matched = true
		}
	}
	return matched
}

func (s *Server) validKnownAgentToken(tok string) bool {
	matched := s.validAgentToken(tok)
	for _, nodeTok := range s.cfg.AgentNodeTokens {
		if constantTimeTokenEqual(tok, nodeTok) {
			matched = true
		}
	}
	return matched
}

func (s *Server) validAgentTokenForNode(tok string, nodeID string) bool {
	tok = strings.TrimSpace(tok)
	nodeID = strings.TrimSpace(nodeID)
	if tok == "" || nodeID == "" {
		return false
	}
	if nodeTok := strings.TrimSpace(s.cfg.AgentNodeTokens[nodeID]); nodeTok != "" {
		if constantTimeTokenEqual(tok, nodeTok) {
			return true
		}
		return !s.cfg.AgentNodeTokenEnforce && s.validAgentToken(tok)
	}
	return s.validAgentToken(tok)
}

func (s *Server) authorizeAgentNode(c *gin.Context, nodeID string) bool {
	tok := strings.TrimSpace(c.GetHeader("X-Agent-Token"))
	if !s.validAgentTokenForNode(tok, nodeID) {
		reason := s.classifyAgentAuthFailure(tok, nodeID)
		if reason == "" {
			reason = agentAuthNodeNotAuthorized
		}
		s.recordAgentAuthFailure(c, reason, nodeID)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return false
	}
	return true
}

func (s *Server) authAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		// 1) 优先支持脚本类 Bearer admin_token
		auth := strings.TrimSpace(c.GetHeader("Authorization"))
		const prefix = "Bearer "
		if strings.HasPrefix(auth, prefix) && constantTimeTokenEqual(strings.TrimPrefix(auth, prefix), s.cfg.AdminToken) {
			c.Set("auth_method", "token")
			c.Set("auth_role", "admin")
			c.Set("auth_perms", uint32(permViewBoard|permViewNodes|permManageNodes|permReviewRequests|permManagePoints|permManagePlatformUsers|permPointsUsers|permPointsBatchFiltered|permPointsBatchAll|permPointsRecords|permPointsMonthly|permPointsSpecialRules))
			c.Next()
			return
		}

		// 2) Web 登录会话（cookie）
		if s.cfg.SessionHours == 0 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		secret := strings.TrimSpace(s.cfg.AuthSecret)
		cookie, err := c.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(cookie) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		p, err := verifySession(secret, cookie, time.Now())
		if err != nil || strings.TrimSpace(p.Username) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		role, perms, ok, err := s.store.ResolveSessionRolePerms(c.Request.Context(), p.Username)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if !ok || (role != "admin" && role != "power_user") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set("auth_method", "session")
		c.Set("auth_user", p.Username)
		c.Set("auth_role", role)
		c.Set("auth_perms", perms)
		c.Set("csrf", p.Nonce)

		// CSRF：仅对“有副作用”的请求要求 header（GET 不需要）
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead && c.Request.Method != http.MethodOptions {
			want := p.Nonce
			got := strings.TrimSpace(c.GetHeader("X-CSRF-Token"))
			if want == "" || got == "" || !constantTimeTokenEqual(got, want) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_required"})
				return
			}
		}
		c.Next()
	}
}

// hasAdminBearer 判断请求是否携带有效的 admin_token（脚本/运维通道）。
func (s *Server) hasAdminBearer(c *gin.Context) bool {
	auth := strings.TrimSpace(c.GetHeader("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	return constantTimeTokenEqual(strings.TrimPrefix(auth, prefix), s.cfg.AdminToken)
}

// hasAgentBearer 判断请求是否携带有效的 Agent token（全局 / legacy / 每节点）。
func (s *Server) hasAgentToken(c *gin.Context) bool {
	tok := strings.TrimSpace(c.GetHeader("X-Agent-Token"))
	if tok == "" {
		return false
	}
	return s.validKnownAgentToken(tok)
}

// sessionUser 在不触发 CSRF 校验的前提下解析登录会话（仅用于只读接口的身份判定）。
func (s *Server) sessionUser(c *gin.Context) (username string, role string, ok bool) {
	if s.cfg.SessionHours == 0 {
		return "", "", false
	}
	cookie, err := c.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(cookie) == "" {
		return "", "", false
	}
	p, err := verifySession(strings.TrimSpace(s.cfg.AuthSecret), cookie, time.Now())
	if err != nil || strings.TrimSpace(p.Username) == "" {
		return "", "", false
	}
	resolvedRole, _, exists, err := s.store.ResolveSessionRolePerms(c.Request.Context(), p.Username)
	if err != nil || !exists {
		return "", "", false
	}
	return p.Username, resolvedRole, true
}

// authOperator 保护「只读但不应公开」的运维接口：admin_token 或 Agent token 均可。
func (s *Server) authOperator() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.hasAdminBearer(c) || s.hasAgentToken(c) {
			c.Next()
			return
		}
		if _, role, ok := s.sessionUser(c); ok && (role == "admin" || role == "power_user") {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
	}
}

// authSelfOrOperator 保护 /api/users/:username/* 这类按用户名查询的接口：
// 允许 admin_token、Agent token（节点侧自助脚本）、管理员会话，或用户查询本人数据。
// 修复：此前这两个接口完全公开，任何人都可以枚举用户名并读取余额/用量。
func (s *Server) authSelfOrOperator() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.hasAdminBearer(c) || s.hasAgentToken(c) {
			c.Next()
			return
		}
		username, role, ok := s.sessionUser(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		if selfOrOperatorAllowed(role, username, c.Param("username")) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

// selfOrOperatorAllowed 是 authSelfOrOperator 在解析出会话身份之后的判定逻辑，
// 抽成纯函数以便在没有数据库的情况下测试。空用户名一律拒绝，避免两端同时为空时误放行。
func selfOrOperatorAllowed(role string, sessionUsername string, pathUsername string) bool {
	if role == "admin" || role == "power_user" {
		return true
	}
	sessionUsername = strings.TrimSpace(sessionUsername)
	pathUsername = strings.TrimSpace(pathUsername)
	if sessionUsername == "" || pathUsername == "" {
		return false
	}
	return strings.EqualFold(sessionUsername, pathUsername)
}

func getAuthRole(c *gin.Context) string {
	if v, ok := c.Get("auth_role"); ok {
		if s, ok2 := v.(string); ok2 {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func getAuthPerms(c *gin.Context) uint32 {
	if v, ok := c.Get("auth_perms"); ok {
		switch t := v.(type) {
		case uint32:
			return t
		case int:
			if t >= 0 {
				return uint32(t)
			}
		}
	}
	return 0
}

func (s *Server) requireSuperAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_method"))) == "token" {
			c.Next()
			return
		}
		if getAuthRole(c) != "admin" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.Next()
	}
}

func (s *Server) requireBoardPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&permViewBoard) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requireNodesPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&permViewNodes) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requireNodesModifyPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&permManageNodes) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) ensureNodeReadable(c *gin.Context, nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return false
	}
	role := getAuthRole(c)
	if role == "admin" {
		return true
	}
	if role != "power_user" {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return false
	}
	username := strings.TrimSpace(c.GetString("auth_user"))
	if username == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return false
	}
	ok, err := s.store.CanPowerUserViewNode(c.Request.Context(), nodeID, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return false
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return false
	}
	if !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return false
	}
	return true
}

func (s *Server) visibleNodeIDsForPowerUser(c *gin.Context) ([]string, bool, error) {
	if getAuthRole(c) != "power_user" {
		return nil, false, nil
	}
	username := strings.TrimSpace(c.GetString("auth_user"))
	if username == "" {
		return nil, true, errors.New("forbidden")
	}
	visible, err := s.store.ListVisibleNodeIDsForPowerUser(c.Request.Context(), username)
	if err != nil {
		return nil, true, err
	}
	return visible, true, nil
}

func (s *Server) adminUsernameSet(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.store.ListAdminUsernames(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(rows))
	for _, u := range rows {
		u = strings.TrimSpace(u)
		if u != "" {
			out[u] = struct{}{}
		}
	}
	return out, nil
}

func (s *Server) requireReviewPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		if canReviewRequests(c) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

// canReviewRequests：管理员，或有审核权限的高级用户。
func canReviewRequests(c *gin.Context) bool {
	switch getAuthRole(c) {
	case "admin":
		return true
	case "power_user":
		return getAuthPerms(c)&permReviewRequests != 0
	}
	return false
}

// requireReviewOrPointsUsersPermission 用于导航待办数：有审核权限或积分申请审批权限之一即可。
func (s *Server) requireReviewOrPointsUsersPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		if canReviewRequests(c) || canReviewPointsRequests(c) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requirePointsPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&permAnyPoints) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requirePointsModulePermission(mask uint32) gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&mask) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requirePointsUsersPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsUsers)
}

func (s *Server) requirePointsBatchFilteredPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsBatchFiltered)
}

func (s *Server) requirePointsBatchAllPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsBatchAll)
}

func (s *Server) requirePointsRecordsPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsRecords)
}

func (s *Server) requirePointsMonthlyPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsMonthly)
}

func (s *Server) requirePointsSpecialRulesPermission() gin.HandlerFunc {
	return s.requirePointsModulePermission(permPointsSpecialRules)
}

func (s *Server) requirePlatformUsersOrPointsUsersPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" {
			perms := getAuthPerms(c)
			if (perms&permManagePlatformUsers) != 0 || (perms&permPointsUsers) != 0 {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) requirePlatformUsersPermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := getAuthRole(c)
		if role == "admin" {
			c.Next()
			return
		}
		if role == "power_user" && (getAuthPerms(c)&permManagePlatformUsers) != 0 {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func (s *Server) handleBalance(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}

	ctx := c.Request.Context()
	// 只读查询：不再隐式创建用户。此前使用 EnsureUserTx，配合公开路由会让任意调用方
	// 通过查询不存在的用户名在 users 表中写入新行。
	u, err := s.store.GetUser(ctx, username)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exclusiveTotal, err := s.store.GetUserExclusiveBalanceTotal(ctx, username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	manualBlocked, err := s.store.IsUserManuallyBlocked(ctx, username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	effectiveBalance := u.UsableBalance()
	effectiveStatus := EffectiveStatusForBalance(u.Status, manualBlocked, effectiveBalance, s.cfg.WarningThreshold, s.cfg.LimitedThreshold)
	currentOverdraft := 0.0
	if effectiveBalance < 0 {
		currentOverdraft = -effectiveBalance
	}
	maxOverdraftLimit := normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit)

	c.JSON(http.StatusOK, gin.H{
		"username":                    u.Username,
		"balance":                     u.Balance,
		"general_balance":             u.Balance,
		"carryover_balance":           u.CarryoverBalance,
		"topup_balance":               u.TopupBalance,
		"exclusive_balance":           exclusiveTotal,
		"total_balance":               round4(effectiveBalance + exclusiveTotal),
		"status":                      effectiveStatus,
		"warning_threshold_points":    s.cfg.WarningThreshold,
		"limited_threshold_points":    s.cfg.LimitedThreshold,
		"monthly_max_overdraft_limit": maxOverdraftLimit,
		"current_overdraft_points":    currentOverdraft,
		"overdraft_exceeded":          isOverdraftExceeded(effectiveBalance, maxOverdraftLimit),
		"manual_blocked":              manualBlocked,
	})
}

func (s *Server) handleUserUsage(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}

	records, err := s.store.ListUsageByUser(c.Request.Context(), username, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"records": records})
}

type rechargeReq struct {
	Amount float64 `json:"amount"`
	Method string  `json:"method"`
}

func (s *Server) handleRecharge(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanManageRegularPlatformUser(c, username) {
		return
	}

	var req rechargeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	now := time.Now()
	var res BalanceUpdateResult
	// 充值进入不过期的充值积分池（先抵扣欠费）；负数是扣减更正，从月度额度扣。
	scope := "topup"
	if req.Amount < 0 {
		scope = "general"
	}
	if err := s.store.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		if req.Amount == 0 {
			return errors.New("amount 不能为 0")
		}
		res, err = s.store.AdjustUserPointsScopeTx(ctx, tx, username, scope, req.Amount, req.Method, now, s.cfg)
		return err
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	usableBalance := res.User.UsableBalance()
	quotaRefreshTargets := 0
	quotaRefreshError := ""
	if s.cfg.EnableCPUControl {
		n, err := s.refreshCPUQuotaForBillingUser(
			ctx,
			username,
			usableBalance,
			fmt.Sprintf("管理员积分调整后重算限速（%s）", username),
		)
		if err != nil {
			quotaRefreshError = err.Error()
			log.Printf("积分调整后刷新 CPU 限速失败 username=%s err=%v", username, err)
		} else {
			quotaRefreshTargets = n
		}
	}
	gpuRefreshTargets := 0
	gpuRefreshError := ""
	memoryRefreshTargets := 0
	memoryRefreshError := ""
	n, err := s.refreshGPUAccessForBillingUser(
		ctx,
		username,
		usableBalance,
		fmt.Sprintf("管理员积分调整后同步 GPU 限制（%s）", username),
	)
	if err != nil {
		gpuRefreshError = err.Error()
		log.Printf("积分调整后刷新 GPU 限制失败 username=%s err=%v", username, err)
	} else {
		gpuRefreshTargets = n
	}
	n, err = s.refreshMemoryLimitForBillingUser(
		ctx,
		username,
		usableBalance,
		fmt.Sprintf("管理员积分调整后同步内存限额（%s）", username),
	)
	if err != nil {
		memoryRefreshError = err.Error()
		log.Printf("积分调整后刷新内存限额失败 username=%s err=%v", username, err)
	} else {
		memoryRefreshTargets = n
	}

	exclusiveTotal, err := s.store.GetUserExclusiveBalanceTotal(ctx, username)
	if err != nil {
		log.Printf("充值后读取专属积分失败 username=%s err=%v", username, err)
	}
	c.JSON(http.StatusOK, gin.H{
		"username":               res.User.Username,
		"scope":                  scope,
		"balance":                res.User.Balance,
		"general_balance":        res.User.Balance,
		"carryover_balance":      res.User.CarryoverBalance,
		"topup_balance":          res.User.TopupBalance,
		"exclusive_balance":      exclusiveTotal,
		"total_balance":          round4(usableBalance + exclusiveTotal),
		"status":                 res.User.Status,
		"quota_refresh_targets":  quotaRefreshTargets,
		"quota_refresh_error":    quotaRefreshError,
		"gpu_refresh_targets":    gpuRefreshTargets,
		"gpu_refresh_error":      gpuRefreshError,
		"memory_refresh_targets": memoryRefreshTargets,
		"memory_refresh_error":   memoryRefreshError,
	})
}

func (s *Server) handleAdminUsers(c *gin.Context) {
	limit := 1000
	users, err := s.store.ListUsers(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (s *Server) handleAdminUserDetails(c *gin.Context) {
	limit := 1000
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	rows, err := s.store.ListAdminUserDetails(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": rows, "registered_count": s.queryCount(c.Request.Context(), `SELECT COUNT(1) FROM user_accounts`)})
}

func platformUserCSVHeaders() []string {
	return []string{
		"username",
		"email",
		"password_hash",
		"real_name",
		"student_id",
		"advisor",
		"expected_graduation_year",
		"expected_graduation_month",
		"phone",
		"platform_uid",
		"role",
		"last_login_at",
		"two_factor_enabled",
		"two_factor_secret",
		"two_factor_pending_secret",
		"reset_token_hash",
		"reset_token_expire_at",
		"account_created_at",
		"account_updated_at",
		"general_balance",
		"carryover_balance",
		"status",
		"blocked_at",
		"user_created_at",
		"user_last_charge_time",
		"can_view_board",
		"can_view_nodes",
		"can_manage_nodes",
		"can_manage_points",
		"can_points_users",
		"can_points_batch_filtered",
		"can_points_batch_all",
		"can_points_records",
		"can_points_monthly",
		"can_points_special_rules",
		"can_review_requests",
		"can_manage_platform_users",
		"topup_balance",
	}
}

func formatPlatformUserCSVTimePtr(v *time.Time) string {
	if v == nil || v.IsZero() {
		return ""
	}
	return v.Format(time.RFC3339)
}

func formatPlatformUserCSVTime(v time.Time) string {
	if v.IsZero() {
		return ""
	}
	return v.Format(time.RFC3339)
}

func csvHeaderIndexMap(header []string) map[string]int {
	out := make(map[string]int, len(header))
	for i, name := range header {
		key := strings.TrimSpace(strings.TrimPrefix(name, "\ufeff"))
		if key != "" {
			out[key] = i
		}
	}
	return out
}

func csvFieldValue(record []string, index map[string]int, key string) string {
	i, ok := index[key]
	if !ok || i < 0 || i >= len(record) {
		return ""
	}
	return strings.TrimSpace(record[i])
}

func parseCSVBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "f", "no", "n":
		return false, nil
	case "1", "true", "t", "yes", "y":
		return true, nil
	default:
		return false, fmt.Errorf("布尔值不合法：%s", v)
	}
}

func parseCSVInt(v string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func parseCSVFloat(v string) (float64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	return strconv.ParseFloat(v, 64)
}

func parseCSVTimePtr(v string) (*time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	t, err := parseTimeFlexible(v)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func parsePlatformUserBackupCSVRow(header map[string]int, record []string) (PlatformUserBackupRow, error) {
	required := []string{
		"username", "email", "password_hash", "real_name", "student_id", "advisor", "expected_graduation_year",
		"expected_graduation_month", "phone", "role", "account_created_at", "account_updated_at",
		"general_balance", "carryover_balance", "status", "user_created_at", "user_last_charge_time",
	}
	for _, key := range required {
		if _, ok := header[key]; !ok {
			return PlatformUserBackupRow{}, fmt.Errorf("缺少 CSV 列：%s", key)
		}
	}
	var out PlatformUserBackupRow
	out.Username = csvFieldValue(record, header, "username")
	out.Email = csvFieldValue(record, header, "email")
	out.PasswordHash = csvFieldValue(record, header, "password_hash")
	out.RealName = csvFieldValue(record, header, "real_name")
	out.StudentID = csvFieldValue(record, header, "student_id")
	out.Advisor = csvFieldValue(record, header, "advisor")
	out.Phone = csvFieldValue(record, header, "phone")
	out.Role = csvFieldValue(record, header, "role")
	out.TwoFactorSecret = csvFieldValue(record, header, "two_factor_secret")
	out.TwoFactorPendingSecret = csvFieldValue(record, header, "two_factor_pending_secret")
	out.ResetTokenHash = csvFieldValue(record, header, "reset_token_hash")
	var err error
	if out.ExpectedGraduationYear, err = parseCSVInt(csvFieldValue(record, header, "expected_graduation_year")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("expected_graduation_year 解析失败：%w", err)
	}
	if out.ExpectedGraduationMonth, err = parseCSVInt(csvFieldValue(record, header, "expected_graduation_month")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("expected_graduation_month 解析失败：%w", err)
	}
	uid, err := parseCSVInt(csvFieldValue(record, header, "platform_uid"))
	if err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("platform_uid 解析失败：%w", err)
	}
	if uid > 0 {
		out.PlatformUID = &uid
	}
	if out.LastLoginAt, err = parseCSVTimePtr(csvFieldValue(record, header, "last_login_at")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("last_login_at 解析失败：%w", err)
	}
	if out.TwoFactorEnabled, err = parseCSVBool(csvFieldValue(record, header, "two_factor_enabled")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("two_factor_enabled 解析失败：%w", err)
	}
	if out.ResetTokenExpireAt, err = parseCSVTimePtr(csvFieldValue(record, header, "reset_token_expire_at")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("reset_token_expire_at 解析失败：%w", err)
	}
	accountCreatedAt, err := parseCSVTimePtr(csvFieldValue(record, header, "account_created_at"))
	if err != nil || accountCreatedAt == nil {
		return PlatformUserBackupRow{}, fmt.Errorf("account_created_at 解析失败：%w", err)
	}
	out.AccountCreatedAt = *accountCreatedAt
	accountUpdatedAt, err := parseCSVTimePtr(csvFieldValue(record, header, "account_updated_at"))
	if err != nil || accountUpdatedAt == nil {
		return PlatformUserBackupRow{}, fmt.Errorf("account_updated_at 解析失败：%w", err)
	}
	out.AccountUpdatedAt = *accountUpdatedAt
	if out.GeneralBalance, err = parseCSVFloat(csvFieldValue(record, header, "general_balance")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("general_balance 解析失败：%w", err)
	}
	if out.CarryoverBalance, err = parseCSVFloat(csvFieldValue(record, header, "carryover_balance")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("carryover_balance 解析失败：%w", err)
	}
	// topup_balance 是 0088 之后新增的列；旧备份没有这一列：已有用户保留现有充值积分，新建用户为 0。
	if _, ok := header["topup_balance"]; ok {
		out.TopupBalanceSet = true
		if out.TopupBalance, err = parseCSVFloat(csvFieldValue(record, header, "topup_balance")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("topup_balance 解析失败：%w", err)
		}
		if out.TopupBalance < 0 {
			return PlatformUserBackupRow{}, errors.New("topup_balance 不能为负数")
		}
	}
	out.Status = csvFieldValue(record, header, "status")
	if out.BlockedAt, err = parseCSVTimePtr(csvFieldValue(record, header, "blocked_at")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("blocked_at 解析失败：%w", err)
	}
	userCreatedAt, err := parseCSVTimePtr(csvFieldValue(record, header, "user_created_at"))
	if err != nil || userCreatedAt == nil {
		return PlatformUserBackupRow{}, fmt.Errorf("user_created_at 解析失败：%w", err)
	}
	out.UserCreatedAt = *userCreatedAt
	userLastChargeTime, err := parseCSVTimePtr(csvFieldValue(record, header, "user_last_charge_time"))
	if err != nil || userLastChargeTime == nil {
		return PlatformUserBackupRow{}, fmt.Errorf("user_last_charge_time 解析失败：%w", err)
	}
	out.UserLastChargeTime = *userLastChargeTime
	if out.CanViewBoard, err = parseCSVBool(csvFieldValue(record, header, "can_view_board")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("can_view_board 解析失败：%w", err)
	}
	if out.CanViewNodes, err = parseCSVBool(csvFieldValue(record, header, "can_view_nodes")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("can_view_nodes 解析失败：%w", err)
	}
	if out.CanManageNodes, err = parseCSVBool(csvFieldValue(record, header, "can_manage_nodes")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("can_manage_nodes 解析失败：%w", err)
	}
	if out.CanManagePoints, err = parseCSVBool(csvFieldValue(record, header, "can_manage_points")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("can_manage_points 解析失败：%w", err)
	}
	if _, ok := header["can_points_users"]; ok {
		if out.CanPointsUsers, err = parseCSVBool(csvFieldValue(record, header, "can_points_users")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_users 解析失败：%w", err)
		}
	}
	if _, ok := header["can_points_batch_filtered"]; ok {
		if out.CanPointsBatchFiltered, err = parseCSVBool(csvFieldValue(record, header, "can_points_batch_filtered")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_batch_filtered 解析失败：%w", err)
		}
	}
	if _, ok := header["can_points_batch_all"]; ok {
		if out.CanPointsBatchAll, err = parseCSVBool(csvFieldValue(record, header, "can_points_batch_all")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_batch_all 解析失败：%w", err)
		}
	}
	if _, ok := header["can_points_records"]; ok {
		if out.CanPointsRecords, err = parseCSVBool(csvFieldValue(record, header, "can_points_records")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_records 解析失败：%w", err)
		}
	}
	if _, ok := header["can_points_monthly"]; ok {
		if out.CanPointsMonthly, err = parseCSVBool(csvFieldValue(record, header, "can_points_monthly")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_monthly 解析失败：%w", err)
		}
	}
	if _, ok := header["can_points_special_rules"]; ok {
		if out.CanPointsSpecialRules, err = parseCSVBool(csvFieldValue(record, header, "can_points_special_rules")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_points_special_rules 解析失败：%w", err)
		}
	}
	if out.CanReviewRequests, err = parseCSVBool(csvFieldValue(record, header, "can_review_requests")); err != nil {
		return PlatformUserBackupRow{}, fmt.Errorf("can_review_requests 解析失败：%w", err)
	}
	if _, ok := header["can_manage_platform_users"]; ok {
		if out.CanManagePlatformUsers, err = parseCSVBool(csvFieldValue(record, header, "can_manage_platform_users")); err != nil {
			return PlatformUserBackupRow{}, fmt.Errorf("can_manage_platform_users 解析失败：%w", err)
		}
	}
	if out.CanManagePoints && !out.CanPointsUsers && !out.CanPointsBatchFiltered && !out.CanPointsBatchAll && !out.CanPointsRecords && !out.CanPointsMonthly && !out.CanPointsSpecialRules {
		out.CanPointsUsers = true
		out.CanPointsBatchFiltered = true
		out.CanPointsBatchAll = true
		out.CanPointsRecords = true
		out.CanPointsMonthly = true
		out.CanPointsSpecialRules = true
	}
	return out, nil
}

func (s *Server) handleAdminUsersExportCSV(c *gin.Context) {
	rows, err := s.store.ListPlatformUserBackupRows(c.Request.Context(), 50000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	filename := "platform_users_backup.csv"
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	c.Header("Cache-Control", "no-store")
	_, _ = c.Writer.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(c.Writer)
	if err := w.Write(platformUserCSVHeaders()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	for _, row := range rows {
		uidText := ""
		if row.PlatformUID != nil && *row.PlatformUID > 0 {
			uidText = strconv.Itoa(*row.PlatformUID)
		}
		record := []string{
			row.Username,
			row.Email,
			row.PasswordHash,
			row.RealName,
			row.StudentID,
			row.Advisor,
			strconv.Itoa(row.ExpectedGraduationYear),
			strconv.Itoa(row.ExpectedGraduationMonth),
			row.Phone,
			uidText,
			row.Role,
			formatPlatformUserCSVTimePtr(row.LastLoginAt),
			strconv.FormatBool(row.TwoFactorEnabled),
			row.TwoFactorSecret,
			row.TwoFactorPendingSecret,
			row.ResetTokenHash,
			formatPlatformUserCSVTimePtr(row.ResetTokenExpireAt),
			formatPlatformUserCSVTime(row.AccountCreatedAt),
			formatPlatformUserCSVTime(row.AccountUpdatedAt),
			strconv.FormatFloat(row.GeneralBalance, 'f', -1, 64),
			strconv.FormatFloat(row.CarryoverBalance, 'f', -1, 64),
			row.Status,
			formatPlatformUserCSVTimePtr(row.BlockedAt),
			formatPlatformUserCSVTime(row.UserCreatedAt),
			formatPlatformUserCSVTime(row.UserLastChargeTime),
			strconv.FormatBool(row.CanViewBoard),
			strconv.FormatBool(row.CanViewNodes),
			strconv.FormatBool(row.CanManageNodes),
			strconv.FormatBool(row.CanManagePoints),
			strconv.FormatBool(row.CanPointsUsers),
			strconv.FormatBool(row.CanPointsBatchFiltered),
			strconv.FormatBool(row.CanPointsBatchAll),
			strconv.FormatBool(row.CanPointsRecords),
			strconv.FormatBool(row.CanPointsMonthly),
			strconv.FormatBool(row.CanPointsSpecialRules),
			strconv.FormatBool(row.CanReviewRequests),
			strconv.FormatBool(row.CanManagePlatformUsers),
			strconv.FormatFloat(row.TopupBalance, 'f', -1, 64),
		}
		if err := w.Write(record); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
}

func (s *Server) handleAdminUsersImportCSV(c *gin.Context) {
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请上传 file 字段对应的 CSV 文件"})
		return
	}
	defer file.Close()
	reader := csv.NewReader(file)
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("CSV 解析失败：%v", err)})
		return
	}
	if len(records) <= 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "CSV 内容为空"})
		return
	}
	header := csvHeaderIndexMap(records[0])
	rows := make([]PlatformUserBackupRow, 0, len(records)-1)
	seenUsername := make(map[string]int, len(records)-1)
	for i, record := range records[1:] {
		lineNo := i + 2
		row, err := parsePlatformUserBackupCSVRow(header, record)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("第 %d 行：%v", lineNo, err)})
			return
		}
		if prev, ok := seenUsername[row.Username]; ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("第 %d 行：username 与第 %d 行重复", lineNo, prev)})
			return
		}
		seenUsername[row.Username] = lineNo
		rows = append(rows, row)
	}

	operator := s.currentOperator(c)
	createdCount := 0
	updatedCount := 0
	promotedCount := 0
	demotedCount := 0
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		for i, row := range rows {
			created, promoted, demoted, err := s.store.UpsertPlatformUserBackupTx(c.Request.Context(), tx, row, operator)
			if err != nil {
				return fmt.Errorf("第 %d 行：%w", i+2, err)
			}
			if created {
				createdCount++
			} else {
				updatedCount++
			}
			if promoted {
				promotedCount++
			}
			if demoted {
				demotedCount++
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"imported":       len(rows),
		"created":        createdCount,
		"updated":        updatedCount,
		"promoted":       promotedCount,
		"demoted":        demotedCount,
		"registered_cnt": s.queryCount(c.Request.Context(), `SELECT COUNT(1) FROM user_accounts`),
	})
}

func (s *Server) handleAdminUserProfile(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	ctx := c.Request.Context()
	acc, err := s.store.GetUserAccountByUsername(ctx, username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	role := "user"
	email := ""
	realName := ""
	studentID := ""
	advisor := ""
	expectedGradYear := 0
	expectedGradMonth := 0
	phone := ""
	var platformUID *int
	var createdAt any = nil
	var updatedAt any = nil
	twoFactorEnabled := false

	if err == nil {
		role = acc.Role
		email = acc.Email
		realName = acc.RealName
		studentID = acc.StudentID
		advisor = acc.Advisor
		expectedGradYear = acc.ExpectedGraduationYear
		expectedGradMonth = acc.ExpectedGraduationMonth
		phone = acc.Phone
		platformUID = acc.PlatformUID
		createdAt = acc.CreatedAt
		updatedAt = acc.UpdatedAt
		twoFactorEnabled = acc.TwoFactorEnabled
	} else {
		// 兼容 admin/power_user：这些账号不在 user_accounts 里，也需要可点击查看详情。
		rows, detailErr := s.store.ListAdminUserDetails(ctx, 5000)
		if detailErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": detailErr.Error()})
			return
		}
		found := false
		for _, d := range rows {
			if strings.TrimSpace(d.Username) != username {
				continue
			}
			found = true
			role = d.Role
			email = d.Email
			realName = d.RealName
			studentID = d.StudentID
			advisor = d.Advisor
			expectedGradYear = d.ExpectedGradYear
			expectedGradMonth = d.ExpectedGradMonth
			phone = d.Phone
			platformUID = d.PlatformUID
			twoFactorEnabled = d.TwoFactorEnabled
			break
		}
		if !found {
			c.JSON(http.StatusNotFound, gin.H{"error": "平台账号不存在"})
			return
		}
		if getAuthRole(c) == "power_user" && role == "admin" {
			c.JSON(http.StatusNotFound, gin.H{"error": "平台账号不存在"})
			return
		}
		if role == "admin" || role == "power_user" {
			p, pErr := s.store.GetAdminProfile(ctx, username)
			if pErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": pErr.Error()})
				return
			}
			realName = strings.TrimSpace(p.RealName)
			email = strings.TrimSpace(p.Email)
			phone = strings.TrimSpace(p.Phone)
			createdAt = p.CreatedAt
			updatedAt = p.UpdatedAt
		}
	}

	u, err := s.store.GetUser(ctx, username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	balance := s.cfg.DefaultBalance
	carryoverBalance := 0.0
	topupBalance := 0.0
	status := "normal"
	if err == nil {
		balance = u.Balance
		carryoverBalance = u.CarryoverBalance
		topupBalance = u.TopupBalance
		status = u.Status
	}
	exclusiveTotal, err := s.store.GetUserExclusiveBalanceTotal(ctx, username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exclusiveRows, err := s.store.ListNodeExclusivePointsByUser(ctx, username, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	monthUsedPoints, totalUsedPoints, err := s.store.GetUserUsageCostSummary(ctx, username, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	accounts, err := s.store.ListUserNodeAccountsByBilling(ctx, username, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.annotateUserNodeAccountsIdentityState(ctx, accounts); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if getAuthRole(c) == "power_user" {
		viewer := strings.TrimSpace(c.GetString("auth_user"))
		if viewer != "" {
			visible, vErr := s.store.ListVisibleNodeIDsForPowerUser(ctx, viewer)
			if vErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": vErr.Error()})
				return
			}
			allow := map[string]struct{}{}
			for _, id := range visible {
				allow[strings.TrimSpace(id)] = struct{}{}
			}
			filtered := make([]UserNodeAccount, 0, len(accounts))
			for _, a := range accounts {
				if _, ok := allow[strings.TrimSpace(a.NodeID)]; ok {
					filtered = append(filtered, a)
				}
			}
			accounts = filtered
			filteredExclusive := make([]NodeExclusivePointsBalance, 0, len(exclusiveRows))
			exclusiveTotal = 0
			for _, x := range exclusiveRows {
				if _, ok := allow[strings.TrimSpace(x.NodeID)]; !ok {
					continue
				}
				filteredExclusive = append(filteredExclusive, x)
				exclusiveTotal += x.Balance
			}
			exclusiveRows = filteredExclusive
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"user": gin.H{
			"username":                  username,
			"platform_uid":              platformUID,
			"email":                     email,
			"real_name":                 realName,
			"student_id":                studentID,
			"advisor":                   advisor,
			"expected_graduation_year":  expectedGradYear,
			"expected_graduation_month": expectedGradMonth,
			"phone":                     phone,
			"role":                      role,
			"two_factor_enabled":        twoFactorEnabled,
			"balance":                   balance,
			"general_balance":           balance,
			"carryover_balance":         carryoverBalance,
			"topup_balance":             topupBalance,
			"exclusive_balance":         exclusiveTotal,
			"total_balance":             round4(balance + carryoverBalance + topupBalance + exclusiveTotal),
			"exclusive_balances":        exclusiveRows,
			"month_used_points":         monthUsedPoints,
			"total_used_points":         totalUsedPoints,
			"status":                    status,
			"created_at":                createdAt,
			"updated_at":                updatedAt,
			"node_accounts":             accounts,
		},
	})
}

type adminMyProfileSetReq struct {
	RealName string `json:"real_name"`
	Email    string `json:"email"`
	Phone    string `json:"phone"`
}

func (s *Server) handleAdminMyProfileGet(c *gin.Context) {
	username := strings.TrimSpace(c.GetString("auth_user"))
	if username == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	p, err := s.store.GetAdminProfile(c.Request.Context(), username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"profile": p})
}

func (s *Server) handleAdminMyProfileSet(c *gin.Context) {
	username := strings.TrimSpace(c.GetString("auth_user"))
	if username == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	var req adminMyProfileSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	p, err := s.store.UpsertAdminProfile(c.Request.Context(), username, req.RealName, req.Email, req.Phone)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "profile": p})
}

type adminUserDeleteReq struct {
	Reason string `json:"reason"`
}

type adminUserBlockReq struct {
	Reason string `json:"reason"`
}

func (s *Server) handleAdminUserBlock(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanManageRegularPlatformUser(c, username) {
		return
	}
	var req adminUserBlockReq
	_ = c.ShouldBindJSON(&req)
	reason := strings.TrimSpace(req.Reason)
	operator := s.currentOperator(c)
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		if _, err := s.store.SetUserManualStatusTx(c.Request.Context(), tx, username, "blocked"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entries := make([]sshListEntry, 0, 64)
	entrySeen := map[string]struct{}{}
	addEntry := func(nodeID string, localUsername string) {
		nodeID = strings.TrimSpace(nodeID)
		localUsername = strings.TrimSpace(localUsername)
		if nodeID == "" || localUsername == "" {
			return
		}
		key := nodeID + "|" + localUsername
		if _, ok := entrySeen[key]; ok {
			return
		}
		entrySeen[key] = struct{}{}
		entries = append(entries, sshListEntry{
			NodeID:                 nodeID,
			LocalUsername:          localUsername,
			SourceType:             "platform",
			SourcePlatformUsername: username,
		})
	}
	// 平台账号拉黑统一写入全局(*)黑名单，避免同名节点账号在名单中重复展示。
	accounts, err := s.store.ListUserNodeAccountsByBilling(c.Request.Context(), username, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	accountTargets := make([]UserNodeAccount, 0, len(accounts))
	mappedLocalSet := map[string]struct{}{}
	for _, acc := range accounts {
		accNode := strings.TrimSpace(acc.NodeID)
		accLocal := strings.TrimSpace(acc.LocalUsername)
		if accNode == "" || accLocal == "" {
			continue
		}
		addEntry("*", accLocal)
		mappedLocalSet[accLocal] = struct{}{}
		accountTargets = append(accountTargets, UserNodeAccount{
			NodeID:        accNode,
			LocalUsername: accLocal,
		})
	}
	// 有映射时仅写入真实节点账号，避免额外生成“平台账号同名”的冗余黑名单记录。
	// 无映射时再回退到平台账号名本身，确保仍可阻断同名本地账号登录。
	if len(accountTargets) == 0 {
		addEntry("*", username)
	} else if _, ok := mappedLocalSet[username]; !ok {
		_ = s.store.DeleteBlacklistExact(c.Request.Context(), "*", username)
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "blacklist", "*", username)
	}
	if _, err := s.upsertBlacklistEntries(c.Request.Context(), entries, operator, reason); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	forceSyncNodes := map[string]struct{}{}
	if nodes, err := s.store.ListNodes(c.Request.Context(), 5000); err == nil {
		for _, n := range nodes {
			id := strings.TrimSpace(n.NodeID)
			if id != "" {
				forceSyncNodes[id] = struct{}{}
			}
		}
	}
	for _, e := range entries {
		s.enqueueKickSSHUser(c.Request.Context(), e.NodeID, e.LocalUsername, fmt.Sprintf("管理员 %s 拉黑平台账号，已强制断开 SSH 会话", operator))
	}
	for _, acc := range accountTargets {
		s.enqueueNodeAction(acc.NodeID, Action{
			Type:     "kill_all_processes",
			Username: acc.LocalUsername,
			Reason:   fmt.Sprintf("管理员 %s 拉黑平台账号 %s：立即终止该账号全部进程", operator, username),
		})
		forceSyncNodes[acc.NodeID] = struct{}{}
	}
	for nodeID := range forceSyncNodes {
		s.enqueueNodeAction(nodeID, Action{
			Type:   "force_sync",
			Reason: fmt.Sprintf("管理员 %s 拉黑平台账号 %s：立即刷新 SSH 黑名单策略", operator, username),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                 true,
		"username":           username,
		"status":             "blocked",
		"ssh_blacklisted":    true,
		"covered_accounts":   len(entries),
		"covered_node_count": len(forceSyncNodes),
	})
}

func (s *Server) handleAdminUserUnblock(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanManageRegularPlatformUser(c, username) {
		return
	}
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		_, err := s.store.SetUserManualStatusTx(c.Request.Context(), tx, username, "normal")
		return err
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// 清理该账号对应的黑名单条目（包含 * 与具体节点）：
	// 1) source_platform_username == 平台账号（按平台账号添加时记录）
	// 2) billing_username == 平台账号（由映射推断）
	rows, err := s.store.ListBlacklist(c.Request.Context(), "", 200000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.fillSSHEntryDisplayMeta(c.Request.Context(), "", "blacklist", nil, rows, nil, nil); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	targets := map[string]struct{}{}
	addTarget := func(nodeID string, localUsername string) {
		nodeID = strings.TrimSpace(nodeID)
		localUsername = strings.TrimSpace(localUsername)
		if nodeID == "" || localUsername == "" {
			return
		}
		targets[nodeID+"|"+localUsername] = struct{}{}
	}
	for _, r := range rows {
		billing := strings.TrimSpace(r.BillingUsername)
		sourcePlatform := strings.TrimSpace(r.SourcePlatformUsername)
		if billing != username && sourcePlatform != username {
			continue
		}
		addTarget(r.NodeID, r.LocalUsername)
	}
	for k := range targets {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			continue
		}
		nodeID := parts[0]
		local := parts[1]
		_ = s.store.DeleteBlacklistExact(c.Request.Context(), nodeID, local)
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "blacklist", nodeID, local)
	}
	forceSyncNodes := map[string]struct{}{}
	for k := range targets {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			continue
		}
		nodeID := strings.TrimSpace(parts[0])
		if nodeID == "" {
			continue
		}
		if nodeID == "*" {
			nodes, err := s.store.ListNodes(c.Request.Context(), 5000)
			if err != nil {
				continue
			}
			for _, n := range nodes {
				id := strings.TrimSpace(n.NodeID)
				if id != "" {
					forceSyncNodes[id] = struct{}{}
				}
			}
			continue
		}
		forceSyncNodes[nodeID] = struct{}{}
	}
	operator := s.currentOperator(c)
	for nodeID := range forceSyncNodes {
		s.enqueueNodeAction(nodeID, Action{
			Type:   "force_sync",
			Reason: fmt.Sprintf("管理员 %s 解除平台账号 %s 黑名单：立即刷新 SSH 策略缓存", operator, username),
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "username": username, "status": "normal", "ssh_unblacklisted": true})
}

func (s *Server) handleAdminUserDelete(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanManageRegularPlatformUser(c, username) {
		return
	}
	var req adminUserDeleteReq
	_ = c.ShouldBindJSON(&req)
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	var deleted DeletedUserAccount
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var txErr error
		deleted, txErr = s.store.ArchiveUserAccountTx(c.Request.Context(), tx, username, operator, req.Reason)
		return txErr
	}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "平台账号不存在或已删除"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "deleted": deleted})
}

func (s *Server) handleAdminDeletedUsers(c *gin.Context) {
	includeRestored := strings.TrimSpace(c.Query("include_restored")) == "1"
	limit := parseLimit(c.Query("limit"), 1000, 5000)
	rows, err := s.store.ListDeletedUserAccounts(c.Request.Context(), includeRestored, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": rows})
}

func (s *Server) handleAdminDeletedUserRestore(c *gin.Context) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param("id")), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	var restored DeletedUserAccount
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var txErr error
		restored, txErr = s.store.RestoreDeletedUserAccountTx(c.Request.Context(), tx, id, operator)
		return txErr
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "restored": restored})
}

func (s *Server) handleAdminUserDuplicates(c *gin.Context) {
	username := strings.TrimSpace(c.Query("username"))
	email := strings.TrimSpace(strings.ToLower(c.Query("email")))
	studentID := strings.TrimSpace(c.Query("student_id"))
	limit := parseLimit(c.Query("limit"), 200, 1000)
	active, deleted, err := s.store.FindPlatformUsersByIdentity(c.Request.Context(), username, email, studentID, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"active_users": active, "deleted_users": deleted})
}

func (s *Server) handleAdminGraduationDueUsers(c *gin.Context) {
	limit := parseLimit(c.Query("limit"), 2000, 5000)
	rows, err := s.store.ListGraduationDueUsers(c.Request.Context(), time.Now(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": rows})
}

func graduationDueUIDCSVHeaders() []string {
	return []string{
		"username",
		"real_name",
		"student_id",
		"expected_graduation",
		"overdue_months",
		"platform_uid",
		"node_id",
		"local_username",
		"node_uid",
		"node_primary_gid",
		"shared_node_dir",
		"shared_cluster_dir",
	}
}

func csvOptionalInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

// graduationDueUIDRecords 为每个节点账号映射输出一行；没有映射的用户也保留一行，
// 其平台 UID 与集群共享目录仍可用于清理。node_uid/node_primary_gid 取自节点账号快照。
func graduationDueUIDRecords(users []GraduationReminderUser, accounts map[string][]UserNodeAccount, sharedNodeRoot string, sharedClusterRoot string) [][]string {
	out := make([][]string, 0, len(users))
	for _, u := range users {
		userFields := []string{
			u.Username,
			u.RealName,
			u.StudentID,
			fmt.Sprintf("%04d-%02d", u.ExpectedGraduationYear, u.ExpectedGraduationMonth),
			strconv.Itoa(u.OverdueMonths),
			csvOptionalInt(u.PlatformUID),
		}
		clusterDir := filepath.Join(sharedClusterRoot, u.Username)
		mapped := accounts[u.Username]
		if len(mapped) == 0 {
			record := append([]string(nil), userFields...)
			out = append(out, append(record, "", "", "", "", "", clusterDir))
			continue
		}
		for _, acc := range mapped {
			record := append([]string(nil), userFields...)
			out = append(out, append(record,
				acc.NodeID,
				acc.LocalUsername,
				csvOptionalInt(acc.NodeUID),
				csvOptionalInt(acc.NodePrimaryGID),
				filepath.Join(sharedNodeRoot, acc.NodeID, u.Username),
				clusterDir,
			))
		}
	}
	return out
}

func (s *Server) handleAdminGraduationDueUIDsExportCSV(c *gin.Context) {
	ctx := c.Request.Context()
	limit := parseLimit(c.Query("limit"), 5000, 5000)
	users, err := s.store.ListGraduationDueUsers(ctx, time.Now(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	accounts := make(map[string][]UserNodeAccount, len(users))
	for _, u := range users {
		rows, err := s.store.ListUserNodeAccounts(ctx, u.Username, 1000)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if err := s.annotateUserNodeAccountsIdentityState(ctx, rows); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		accounts[u.Username] = rows
	}
	records := graduationDueUIDRecords(users, accounts, s.cfg.SharedNodeRoot, s.cfg.SharedClusterRoot)

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "graduation_due_uids.csv"))
	c.Header("Cache-Control", "no-store")
	_, _ = c.Writer.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(c.Writer)
	if err := w.Write(graduationDueUIDCSVHeaders()); err != nil {
		log.Printf("[warn] 导出毕业到期 UID 失败：%v", err)
		return
	}
	if err := w.WriteAll(records); err != nil {
		log.Printf("[warn] 导出毕业到期 UID 失败：%v", err)
	}
}

type graduationRemindersSendReq struct {
	Usernames []string `json:"usernames"`
}

type graduationReminderSendResult struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Success  bool   `json:"success"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) handleAdminGraduationRemindersSend(c *gin.Context) {
	var req graduationRemindersSendReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.Usernames) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "usernames 不能为空"})
		return
	}
	settings, err := s.store.GetMailSettings(c.Request.Context(), s.cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	monthStart := time.Now().Format("2006-01")
	platformName := s.platformName(c.Request.Context())
	results := make([]graduationReminderSendResult, 0, len(req.Usernames))
	okCount := 0
	for _, raw := range req.Usernames {
		username := strings.TrimSpace(raw)
		if username == "" {
			continue
		}
		r := graduationReminderSendResult{Username: username}
		email, err := s.store.GetUserEmailByUsername(c.Request.Context(), username)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				r.Success = false
				r.Error = "未找到该用户邮箱"
				results = append(results, r)
				continue
			}
			r.Success = false
			r.Error = err.Error()
			results = append(results, r)
			continue
		}
		r.Email = email
		subject := platformName + " 数据备份提醒（毕业到期）"
		body := fmt.Sprintf(
			"你好 %s，\n\n系统检测到你已达到预计毕业时间（%s）。\n请尽快备份个人数据，平台将在两个月内进行数据清理。\n如需延期，请尽快联系管理员。\n\n%s 团队",
			username,
			monthStart,
			platformName,
		)
		if err := sendPlainTextMail(settings, email, subject, body); err != nil {
			r.Success = false
			r.Error = "发送失败: " + err.Error()
			results = append(results, r)
			continue
		}
		r.Success = true
		okCount++
		results = append(results, r)
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"total":   len(results),
		"success": okCount,
		"failed":  len(results) - okCount,
		"results": results,
	})
}

func (s *Server) handleAnnouncementsList(c *gin.Context) {
	limit := 20
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	rows, err := s.store.ListAnnouncements(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"announcements": rows})
}

func (s *Server) handleUserGuidelineGet(c *gin.Context) {
	content, updatedBy, updatedAt, err := s.store.GetUserGuideline(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"content":    content,
		"updated_by": updatedBy,
		"updated_at": updatedAt,
	})
}

type announcementCreateReq struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Pinned  bool   `json:"pinned"`
}

const maxAnnouncementAttachmentBytes = 30 << 20

func (s *Server) handleAnnouncementCreate(c *gin.Context) {
	if strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "multipart/form-data") {
		s.handleAnnouncementCreateMultipart(c)
		return
	}
	var req announcementCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	createdBy := "admin"
	if v, ok := c.Get("auth_user"); ok {
		if x, ok2 := v.(string); ok2 && strings.TrimSpace(x) != "" {
			createdBy = strings.TrimSpace(x)
		}
	}
	if err := s.store.CreateAnnouncement(c.Request.Context(), req.Title, req.Content, req.Pinned, createdBy, nil); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAnnouncementCreateMultipart(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAnnouncementAttachmentBytes+2<<20)
	if err := c.Request.ParseMultipartForm(maxAnnouncementAttachmentBytes + 2<<20); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "上传内容过大或格式不合法"})
		return
	}
	createdBy := "admin"
	if v, ok := c.Get("auth_user"); ok {
		if x, ok2 := v.(string); ok2 && strings.TrimSpace(x) != "" {
			createdBy = strings.TrimSpace(x)
		}
	}
	title := strings.TrimSpace(c.PostForm("title"))
	content := strings.TrimSpace(c.PostForm("content"))
	pinnedText := strings.TrimSpace(strings.ToLower(c.PostForm("pinned")))
	pinned := pinnedText == "1" || pinnedText == "true" || pinnedText == "yes" || pinnedText == "on"

	var attachment *AnnouncementAttachmentInput
	file, header, err := c.Request.FormFile("attachment")
	if err == nil {
		defer file.Close()
		data, readErr := io.ReadAll(io.LimitReader(file, maxAnnouncementAttachmentBytes+1))
		if readErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "读取附件失败"})
			return
		}
		if len(data) > maxAnnouncementAttachmentBytes {
			c.JSON(http.StatusBadRequest, gin.H{"error": "附件不能超过 30MB"})
			return
		}
		if len(data) > 0 {
			sum := sha256.Sum256(data)
			contentType := strings.TrimSpace(header.Header.Get("Content-Type"))
			if contentType == "" {
				contentType = http.DetectContentType(data)
			}
			filename := strings.TrimSpace(filepath.Base(header.Filename))
			if filename == "." || filename == string(filepath.Separator) {
				filename = "announcement-attachment"
			}
			attachment = &AnnouncementAttachmentInput{
				Filename:    filename,
				ContentType: contentType,
				SizeBytes:   int64(len(data)),
				SHA256:      hex.EncodeToString(sum[:]),
				Data:        data,
			}
		}
	} else if !errors.Is(err, http.ErrMissingFile) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "附件字段不合法"})
		return
	}

	if err := s.store.CreateAnnouncement(c.Request.Context(), title, content, pinned, createdBy, attachment); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAnnouncementAttachmentDownload(c *gin.Context) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	attachment, err := s.store.GetAnnouncementAttachment(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	filename := strings.TrimSpace(attachment.Filename)
	if filename == "" {
		filename = fmt.Sprintf("announcement-%d-attachment", id)
	}
	contentType := strings.TrimSpace(attachment.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	c.Header("Content-Type", contentType)
	c.Header("Content-Length", strconv.Itoa(len(attachment.Data)))
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", filename, url.PathEscape(filename)))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, contentType, attachment.Data)
}

func (s *Server) handleAnnouncementDelete(c *gin.Context) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	if err := s.store.DeleteAnnouncement(c.Request.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type adminGuidelineSetReq struct {
	Content string `json:"content"`
}

type adminNoteUpsertReq struct {
	NoteDate string `json:"note_date"` // YYYY-MM-DD
	Title    string `json:"title"`
	Content  string `json:"content"`
}

func (s *Server) handleAdminGuidelineGet(c *gin.Context) {
	s.handleUserGuidelineGet(c)
}

func (s *Server) handleAdminGuidelineSet(c *gin.Context) {
	var req adminGuidelineSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.store.UpsertUserGuideline(c.Request.Context(), req.Content, s.currentOperator(c)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	content, updatedBy, updatedAt, err := s.store.GetUserGuideline(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"content":    content,
		"updated_by": updatedBy,
		"updated_at": updatedAt,
	})
}

func parseDateYYYYMMDD(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, errors.New("note_date 不能为空")
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return time.Time{}, errors.New("note_date 格式应为 YYYY-MM-DD")
	}
	return t, nil
}

func (s *Server) handleAdminNotesList(c *gin.Context) {
	from := strings.TrimSpace(c.Query("from"))
	to := strings.TrimSpace(c.Query("to"))
	limit := parseLimit(c.Query("limit"), 500, 5000)
	rows, err := s.store.ListAdminNotes(c.Request.Context(), from, to, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"notes": rows})
}

func (s *Server) handleAdminNotesCreate(c *gin.Context) {
	var req adminNoteUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	noteDate, err := parseDateYYYYMMDD(req.NoteDate)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	n, err := s.store.CreateAdminNote(c.Request.Context(), noteDate, req.Title, req.Content, operator)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "note": n})
}

func (s *Server) handleAdminNotesUpdate(c *gin.Context) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	var req adminNoteUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	noteDate, err := parseDateYYYYMMDD(req.NoteDate)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	n, err := s.store.UpdateAdminNote(c.Request.Context(), id, noteDate, req.Title, req.Content, operator)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "note": n})
}

func (s *Server) handleAdminNotesDelete(c *gin.Context) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	if err := s.store.DeleteAdminNote(c.Request.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleUserMe(c *gin.Context) {
	username := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	role := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_role")))
	if role == "admin" {
		c.JSON(http.StatusOK, gin.H{
			"username": username,
			"role":     role,
		})
		return
	}
	acc, err := s.store.GetUserAccountByUsername(c.Request.Context(), username)
	if err != nil {
		if role == "power_user" && errors.Is(err, sql.ErrNoRows) {
			// 兼容“仅创建在 power_users 表中的高级用户”，保留最小可用信息，避免前端空白报错。
			c.JSON(http.StatusOK, gin.H{
				"username": username,
				"role":     role,
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	acc.Role = role
	c.JSON(http.StatusOK, acc)
}

func (s *Server) handleUserMyBalance(c *gin.Context) {
	username := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	balance := s.cfg.DefaultBalance
	carryoverBalance := 0.0
	topupBalance := 0.0
	status := "normal"
	u, err := s.store.GetUser(c.Request.Context(), username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err == nil {
		balance = u.Balance
		carryoverBalance = u.CarryoverBalance
		topupBalance = u.TopupBalance
		status = u.Status
	}
	exclusiveTotal, err := s.store.GetUserExclusiveBalanceTotal(c.Request.Context(), username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exclusiveRows, err := s.store.ListNodeExclusivePointsByUser(c.Request.Context(), username, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	accountCreatedAt, err := s.store.GetUserAccountCreatedAt(c.Request.Context(), username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	monthUsedPoints, totalUsedPoints, err := s.store.GetUserUsageCostSummary(c.Request.Context(), username, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	manualBlocked, err := s.store.IsUserManuallyBlocked(c.Request.Context(), username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	effectiveBalance := round4(balance + carryoverBalance + topupBalance)
	effectiveStatus := EffectiveStatusForBalance(status, manualBlocked, effectiveBalance, s.cfg.WarningThreshold, s.cfg.LimitedThreshold)
	currentOverdraft := 0.0
	if effectiveBalance < 0 {
		currentOverdraft = -effectiveBalance
	}
	maxOverdraftLimit := normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit)
	totalBalance := round4(effectiveBalance + exclusiveTotal)
	c.JSON(http.StatusOK, gin.H{
		"username":                    username,
		"balance":                     balance,
		"general_balance":             balance,
		"carryover_balance":           carryoverBalance,
		"topup_balance":               topupBalance,
		"exclusive_balance":           exclusiveTotal,
		"total_balance":               totalBalance,
		"exclusive_balances":          exclusiveRows,
		"status":                      effectiveStatus,
		"account_created_at":          accountCreatedAt,
		"month_remaining_points":      totalBalance,
		"month_used_points":           monthUsedPoints,
		"total_used_points":           totalUsedPoints,
		"warning_threshold_points":    s.cfg.WarningThreshold,
		"limited_threshold_points":    s.cfg.LimitedThreshold,
		"monthly_max_overdraft_limit": maxOverdraftLimit,
		"current_overdraft_points":    currentOverdraft,
		"overdraft_exceeded":          isOverdraftExceeded(effectiveBalance, maxOverdraftLimit),
		"manual_blocked":              manualBlocked,
	})
}

func userPointsRecordReason(row PointsOperationRecord) string {
	reason := strings.TrimSpace(row.Reason)
	if reason != "" {
		return reason
	}
	switch strings.TrimSpace(row.Method) {
	case "monthly_reset":
		return "月初通用积分重置"
	case "monthly_carryover_reset":
		return "月初结转积分重置"
	case "points_adjust_plus":
		return "管理员手动加分"
	case "points_adjust_carry_plus":
		return "管理员手动增加结转积分"
	case "points_adjust_node_plus":
		return "管理员手动增加节点专属积分"
	case "points_adjust_topup_plus":
		return "管理员充值（不过期）"
	case topupDebtRepayMethod:
		return "充值抵扣欠费"
	case "points_batch_plus", "points_batch_grant":
		return "管理员全体加分"
	case "points_batch_carry_plus":
		return "管理员全体增加结转积分"
	case "points_batch_node_plus":
		return "管理员全体增加节点专属积分"
	case "points_batch_topup_plus":
		return "管理员全体充值（不过期）"
	case "points_batch_filtered_plus":
		return "管理员按筛选结果批量加分"
	case "points_batch_filtered_carry_plus":
		return "管理员按筛选结果批量增加结转积分"
	case "points_batch_filtered_node_plus":
		return "管理员按筛选结果批量增加节点专属积分"
	case "points_batch_filtered_topup_plus":
		return "管理员按筛选结果批量充值（不过期）"
	case "points_batch_filtered_set":
		return "管理员按筛选结果设定通用积分"
	case "points_batch_filtered_set_carry":
		return "管理员按筛选结果设定结转积分"
	case "points_batch_filtered_set_node":
		return "管理员按筛选结果设定节点专属积分"
	case "points_batch_filtered_set_topup":
		return "管理员按筛选结果设定充值积分"
	default:
		return ""
	}
}

func (s *Server) handleUserMyPointsIncrements(c *gin.Context) {
	username := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	sinceID := int64(0)
	if v := strings.TrimSpace(c.Query("since_id")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			sinceID = n
		}
	}

	rows, err := s.store.ListUserPointsIncreaseRecords(c.Request.Context(), username, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	latestRechargeID := int64(0)
	unreadCount := 0
	unreadAmount := 0.0
	for i := range rows {
		if rows[i].RechargeID > latestRechargeID {
			latestRechargeID = rows[i].RechargeID
		}
		rows[i].Reason = userPointsRecordReason(rows[i])
		if rows[i].RechargeID > sinceID {
			if rows[i].Amount > 0 {
				unreadCount++
				unreadAmount += rows[i].Amount
			} else if rows[i].Method == "monthly_reset" || rows[i].Method == "monthly_carryover_reset" {
				unreadCount++
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"records":            rows,
		"unread_count":       unreadCount,
		"unread_amount":      unreadAmount,
		"latest_recharge_id": latestRechargeID,
	})
}

func (s *Server) handleUserMyUsage(c *gin.Context) {
	username := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	records, err := s.store.ListUsageByUser(c.Request.Context(), username, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"records": records})
}

type userProfileUpdateReq struct {
	Email                   string `json:"email"`
	Username                string `json:"username"`
	StudentID               string `json:"student_id"`
	RealName                string `json:"real_name"`
	Advisor                 string `json:"advisor"`
	ExpectedGraduationYear  int    `json:"expected_graduation_year"`
	ExpectedGraduationMonth int    `json:"expected_graduation_month"`
	Phone                   string `json:"phone"`
	ChangeReason            string `json:"change_reason"`
}

func (s *Server) handleUserMyProfileUpdate(c *gin.Context) {
	authUsername := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	var req userProfileUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	req.Username = strings.TrimSpace(req.Username)
	req.StudentID = strings.TrimSpace(req.StudentID)
	req.RealName = strings.TrimSpace(req.RealName)
	req.Advisor = strings.TrimSpace(req.Advisor)
	req.Phone = strings.TrimSpace(req.Phone)
	req.ChangeReason = strings.TrimSpace(req.ChangeReason)
	if req.Email == "" || req.Username == "" || req.StudentID == "" || req.RealName == "" || req.Advisor == "" || req.Phone == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请完整填写资料"})
		return
	}
	profile, err := s.store.GetUserAccountByUsername(c.Request.Context(), authUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	needReview := req.Username != profile.Username || req.Email != strings.ToLower(profile.Email) || req.StudentID != profile.StudentID
	if err := s.store.UpdateUserProfileBase(c.Request.Context(), authUsername, req.RealName, req.Advisor, req.ExpectedGraduationYear, req.ExpectedGraduationMonth, req.Phone); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if needReview {
		if req.ChangeReason == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "修改用户名/邮箱/学号时，请填写变更备注供管理员审核"})
			return
		}
		if err := s.store.CreateProfileChangeRequest(c.Request.Context(), authUsername, req.Username, req.Email, req.StudentID, req.ChangeReason); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ok":                true,
			"profile_updated":   true,
			"request_submitted": true,
			"message":           "资料已保存；用户名/邮箱/学号变更已提交管理员审核",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                true,
		"profile_updated":   true,
		"request_submitted": false,
		"message":           "资料已更新",
	})
}

func (s *Server) handleUserMyProfileChangeRequests(c *gin.Context) {
	authUsername := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	limit := parseLimit(c.Query("limit"), 100, 1000)
	rows, err := s.store.ListProfileChangeRequestsByUser(c.Request.Context(), authUsername, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"requests": rows})
}

type userAccountUpsertReq struct {
	NodeID        string `json:"node_id"`
	LocalUsername string `json:"local_username"`
	Message       string `json:"message"`
}

type userAccountUpdateReq struct {
	OldNodeID        string `json:"old_node_id"`
	OldLocalUsername string `json:"old_local_username"`
	NewNodeID        string `json:"new_node_id"`
	NewLocalUsername string `json:"new_local_username"`
}

type userMappedNodePricePolicy struct {
	nodePrice       *float64
	cpuPrice        *float64
	modelOverrides  map[string]float64
	modelPriceIndex PriceIndex
}

func mapPriceRowsFromOverrides(overrides map[string]float64) []PriceRow {
	if len(overrides) == 0 {
		return nil
	}
	rows := make([]PriceRow, 0, len(overrides))
	for model, price := range overrides {
		rows = append(rows, PriceRow{Model: model, Price: price})
	}
	return rows
}

func resolveMappedNodeGPUPrice(
	gpuModel string,
	policy userMappedNodePricePolicy,
	globalPriceIndex PriceIndex,
	defaultGPUPrice float64,
) (float64, string) {
	if strings.TrimSpace(gpuModel) != "" {
		if v, ok := policy.modelPriceIndex.MatchPrice(gpuModel); ok {
			return v, "node_model_override"
		}
	}
	if policy.nodePrice != nil {
		return *policy.nodePrice, "node_price_policy"
	}
	if strings.TrimSpace(gpuModel) != "" {
		if v, ok := globalPriceIndex.MatchPrice(gpuModel); ok {
			return v, "resource_prices_gpu_model"
		}
	}
	return defaultGPUPrice, "config_default_gpu_price"
}

func (s *Server) buildUserMappedNodeInfos(ctx context.Context, rows []UserNodeAccount) ([]UserMappedNodeInfo, error) {
	if len(rows) == 0 {
		return []UserMappedNodeInfo{}, nil
	}
	globalPrices, err := s.store.ListPrices(ctx)
	if err != nil {
		return nil, err
	}
	globalPriceIndex := NewPriceIndex(globalPrices)
	defaultCPUPrice, defaultCPUPriceSource := s.defaultCPUPricePerCoreMinuteWithSource(ctx)

	statusCache := make(map[string]*NodeStatus, len(rows))
	pricePolicyCache := make(map[string]userMappedNodePricePolicy, len(rows))
	diskQuotaPolicyCache := make(map[string]NodeDiskQuotaPolicy, len(rows))
	diskQuotaPolicyLoaded := make(map[string]bool, len(rows))
	out := make([]UserMappedNodeInfo, 0, len(rows))

	for _, r := range rows {
		nodeID := strings.TrimSpace(r.NodeID)
		localUsername := strings.TrimSpace(r.LocalUsername)
		if nodeID == "" || localUsername == "" {
			continue
		}
		info := UserMappedNodeInfo{
			NodeID:         nodeID,
			LocalUsername:  localUsername,
			BillingEnabled: true,
		}

		nodeStatus, seen := statusCache[nodeID]
		if !seen {
			st, err := s.store.GetNodeStatus(ctx, nodeID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					statusCache[nodeID] = nil
				} else {
					return nil, err
				}
			} else {
				statusCache[nodeID] = &st
				nodeStatus = &st
			}
		}
		if nodeStatus != nil {
			info.CPUModel = strings.TrimSpace(nodeStatus.CPUModel)
			info.CPUCount = nodeStatus.CPUCount
			info.GPUModel = strings.TrimSpace(nodeStatus.GPUModel)
			info.GPUCount = nodeStatus.GPUCount
			info.BillingEnabled = nodeStatus.PointsInterceptEnabled
		}

		policy, seen := pricePolicyCache[nodeID]
		if !seen {
			gpuPrice, cpuPrice, modelOverrides, err := s.store.GetNodePricePolicy(ctx, nodeID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					policy = userMappedNodePricePolicy{
						nodePrice:       nil,
						cpuPrice:        nil,
						modelOverrides:  nil,
						modelPriceIndex: NewPriceIndex(nil),
					}
				} else {
					return nil, err
				}
			} else {
				policy = userMappedNodePricePolicy{
					nodePrice:       gpuPrice,
					cpuPrice:        cpuPrice,
					modelOverrides:  modelOverrides,
					modelPriceIndex: NewPriceIndex(mapPriceRowsFromOverrides(modelOverrides)),
				}
			}
			pricePolicyCache[nodeID] = policy
		}

		gpuPrice, gpuSource := resolveMappedNodeGPUPrice(
			info.GPUModel,
			policy,
			globalPriceIndex,
			s.cfg.DefaultPricePerMinute,
		)
		info.EffectiveGPUPricePerMinute = gpuPrice
		info.GPUPriceSource = gpuSource

		info.EffectiveCPUPricePerCoreMinute = defaultCPUPrice
		info.CPUPriceSource = defaultCPUPriceSource
		if policy.cpuPrice != nil {
			info.EffectiveCPUPricePerCoreMinute = *policy.cpuPrice
			info.CPUPriceSource = "node_cpu_price_policy"
		}

		preferredQuotaMount := ""
		if nodeStatus != nil {
			preferredQuotaMount = pickPreferredQuotaMount(nodeStatus.DiskQuotaMounts)
		}
		diskQuotaPolicy, loaded := diskQuotaPolicyCache[nodeID]
		if !loaded && !diskQuotaPolicyLoaded[nodeID] {
			p, err := s.store.GetNodeDiskQuotaPolicy(ctx, nodeID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					diskQuotaPolicyLoaded[nodeID] = true
				} else {
					return nil, err
				}
			} else {
				diskQuotaPolicy = p
				diskQuotaPolicyCache[nodeID] = p
				diskQuotaPolicyLoaded[nodeID] = true
			}
		}
		effectiveQuotaMount, _, _ := resolveDiskQuotaPolicyValues(diskQuotaPolicy)
		if effectiveQuotaMount == "" {
			effectiveQuotaMount = preferredQuotaMount
		}
		info.HomeQuotaMountpoint = effectiveQuotaMount

		quotaMountCandidates := make([]string, 0, 2)
		if effectiveQuotaMount != "" {
			quotaMountCandidates = append(quotaMountCandidates, effectiveQuotaMount)
		}
		if preferredQuotaMount != "" && preferredQuotaMount != effectiveQuotaMount {
			quotaMountCandidates = append(quotaMountCandidates, preferredQuotaMount)
		}
		for _, mountpoint := range quotaMountCandidates {
			quota, found, err := s.store.GetNodeUserDiskQuota(ctx, nodeID, localUsername, mountpoint)
			if err != nil {
				return nil, err
			}
			if !found || quota == nil {
				continue
			}
			info.HomeQuotaMountpoint = strings.TrimSpace(quota.Mountpoint)
			used := quota.UsedMB
			soft := quota.SoftMB
			hard := quota.HardMB
			updatedAt := quota.UpdatedAt
			info.HomeQuotaUsedMB = &used
			info.HomeQuotaSoftMB = &soft
			info.HomeQuotaHardMB = &hard
			info.HomeQuotaUpdatedAt = &updatedAt
			info.HomeQuotaEnforced = soft > 0 || hard > 0
			break
		}

		out = append(out, info)
	}
	return out, nil
}

func (s *Server) annotateUserNodeAccountsIdentityState(ctx context.Context, rows []UserNodeAccount) error {
	if len(rows) == 0 {
		return nil
	}
	platformUIDCache := make(map[string]int, len(rows))
	platformFoundCache := make(map[string]bool, len(rows))
	for i := range rows {
		billing := strings.TrimSpace(rows[i].BillingUsername)
		if billing == "" {
			continue
		}
		platformUID, found, ok := 0, false, false
		if cached, exists := platformUIDCache[billing]; exists {
			platformUID = cached
			found = platformFoundCache[billing]
			ok = true
		}
		if !ok {
			var err error
			platformUID, found, err = s.store.LookupAnyAccountPlatformUID(ctx, billing)
			if err != nil {
				return err
			}
			platformUIDCache[billing] = platformUID
			platformFoundCache[billing] = found
		}
		if found && platformUID > 0 {
			uid := platformUID
			rows[i].PlatformUID = &uid
		}
		localUID, localGID, foundLocal, err := s.store.GetNodeLocalUserIdentity(ctx, rows[i].NodeID, rows[i].LocalUsername)
		if err != nil {
			return err
		}
		if foundLocal {
			uid := localUID
			gid := localGID
			rows[i].NodeUID = &uid
			rows[i].NodePrimaryGID = &gid
		}
		rows[i].IdentityAligned = found && foundLocal && platformUID > 0 && localUID == platformUID && localGID == platformUID
		classifyUserNodeAccountIdentity(&rows[i], found && platformUID > 0, time.Now())
	}
	return nil
}

func classifyUserNodeAccountIdentity(row *UserNodeAccount, platformIdentityFound bool, now time.Time) {
	if row == nil {
		return
	}
	row.IdentityInitializing = false
	row.IdentityError = ""
	if row.IdentityAligned {
		row.IdentityState = "ready"
		return
	}
	if !platformIdentityFound {
		row.IdentityState = "failed"
		row.IdentityError = "平台账号缺少有效的统一 UID，无法对齐节点身份"
		return
	}

	referenceAt := row.UpdatedAt
	if row.CreatedAt.After(referenceAt) {
		referenceAt = row.CreatedAt
	}
	jobStatus := strings.TrimSpace(row.ProvisionJobStatus)
	// 旧任务不得解释一次较新的映射变更。
	if row.ProvisionJobUpdatedAt != nil && row.ProvisionJobUpdatedAt.Before(referenceAt) {
		jobStatus = ""
	}
	switch jobStatus {
	case "pending":
		// 节点持续上报却在两分钟内一次都未领取动作，通常表示 agent
		// 版本过旧或动作接口异常。不要再永久显示“初始化中”。
		if row.ProvisionAttempts == 0 && row.ProvisionJobUpdatedAt != nil &&
			row.NodeSnapshotUpdatedAt != nil && !row.NodeSnapshotUpdatedAt.Before(*row.ProvisionJobUpdatedAt) &&
			now.Sub(*row.ProvisionJobUpdatedAt) >= 2*time.Minute {
			row.IdentityState = "failed"
			row.IdentityError = "节点持续上报但未领取账号初始化任务，请检查或升级 node-agent"
			return
		}
		if row.ProvisionJobUpdatedAt != nil && now.Sub(*row.ProvisionJobUpdatedAt) >= 10*time.Minute {
			row.IdentityState = "failed"
			row.IdentityError = strings.TrimSpace(row.ProvisionLastError)
			if row.IdentityError == "" {
				row.IdentityError = "初始化任务已等待超过 10 分钟仍未再次投递，请检查节点在线状态和动作接口"
			}
			return
		}
		row.IdentityState = "initializing"
		row.IdentityInitializing = true
		return
	case "leased":
		if row.ProvisionLeaseUntil != nil && now.After(row.ProvisionLeaseUntil.Add(2*time.Minute)) {
			row.IdentityState = "failed"
			row.IdentityError = "节点领取初始化任务后租约已超时，且控制器未能重新投递"
			return
		}
		row.IdentityState = "initializing"
		row.IdentityInitializing = true
		return
	case "failed", "cancelled":
		row.IdentityState = "failed"
		row.IdentityError = strings.TrimSpace(row.ProvisionLastError)
		if row.IdentityError == "" {
			row.IdentityError = "节点账号初始化任务未成功完成"
		}
		return
	case "succeeded":
		if row.ProvisionCompletedAt == nil {
			row.IdentityState = "initializing"
			row.IdentityInitializing = true
			return
		}
		if now.Before(row.ProvisionCompletedAt.Add(2 * time.Minute)) {
			row.IdentityState = "initializing"
			row.IdentityInitializing = true
			return
		}
		if row.NodeSnapshotUpdatedAt == nil || row.NodeSnapshotUpdatedAt.Before(*row.ProvisionCompletedAt) {
			if now.Before(row.ProvisionCompletedAt.Add(10 * time.Minute)) {
				row.IdentityState = "initializing"
				row.IdentityInitializing = true
				return
			}
			row.IdentityState = "failed"
			row.IdentityError = "节点已回执初始化成功，但超过 10 分钟仍未回传新的用户快照"
			return
		}
		row.IdentityState = "failed"
		row.IdentityError = "节点已回执初始化成功，但最新用户快照中目标账号不存在或 UID/GID 不一致"
		return
	}

	// 没有与本次映射对应的任务时，只等待映射之后的第一份节点快照。
	// 一旦节点已经上报过仍找不到精确的 node/local 身份，就明确失败。
	if row.NodeSnapshotUpdatedAt == nil || row.NodeSnapshotUpdatedAt.Before(referenceAt) {
		if now.Sub(referenceAt) >= 10*time.Minute {
			row.IdentityState = "failed"
			row.IdentityError = "映射变更后超过 10 分钟仍未收到节点用户快照"
			return
		}
		row.IdentityState = "initializing"
		row.IdentityInitializing = true
		return
	}
	row.IdentityState = "failed"
	row.IdentityError = "节点最新用户快照中不存在该精确账号，编辑映射不会创建或重命名 Linux 用户"
}

func classifyUserNodeAccountReadiness(row UserNodeAccount) string {
	if state := strings.TrimSpace(row.IdentityState); state != "" {
		return state
	}
	if row.IdentityAligned {
		return "ready"
	}
	if row.IdentityInitializing {
		return "initializing"
	}
	return "failed"
}

func summarizeUserNodeAccountReadiness(rows []UserNodeAccount, statusFilter string) ([]UserNodeAccount, int, int, int) {
	statusFilter = strings.TrimSpace(statusFilter)
	if statusFilter == "" {
		statusFilter = "all"
	}
	filtered := make([]UserNodeAccount, 0, len(rows))
	totalNotReady := 0
	totalInitializing := 0
	totalFailed := 0
	for _, row := range rows {
		status := classifyUserNodeAccountReadiness(row)
		if status == "ready" {
			continue
		}
		totalNotReady++
		if status == "initializing" {
			totalInitializing++
		} else {
			totalFailed++
		}
		if statusFilter == "all" || statusFilter == status {
			filtered = append(filtered, row)
		}
	}
	return filtered, totalNotReady, totalInitializing, totalFailed
}

func (s *Server) mergeMappedAccountsIntoNodeLocalUsers(ctx context.Context, nodeID string, localUsers []NodeLocalUser) ([]NodeLocalUser, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return localUsers, nil
	}
	mappings, err := s.store.ListUserNodeAccountsWithFilter(ctx, "", nodeID, "", 5000)
	if err != nil {
		return nil, err
	}
	if len(mappings) == 0 {
		return localUsers, nil
	}

	out := make([]NodeLocalUser, len(localUsers))
	copy(out, localUsers)
	indexByLocal := make(map[string]int, len(out))
	for i := range out {
		local := strings.TrimSpace(out[i].LocalUsername)
		if local == "" {
			continue
		}
		indexByLocal[local] = i
	}
	for _, m := range mappings {
		local := strings.TrimSpace(m.LocalUsername)
		if local == "" {
			continue
		}
		billing := strings.TrimSpace(m.BillingUsername)
		if idx, ok := indexByLocal[local]; ok {
			out[idx].PlatformUsername = billing
			out[idx].MappingExists = billing != ""
			if billing != "" {
				out[idx].PlatformExists = true
			}
			continue
		}
		out = append(out, NodeLocalUser{
			NodeID:            nodeID,
			LocalUsername:     local,
			PlatformUsername:  billing,
			MappingExists:     billing != "",
			PlatformExists:    billing != "",
			QuotaMountpoint:   "",
			QuotaUsedMB:       nil,
			QuotaSoftMB:       nil,
			QuotaHardMB:       nil,
			CPUQuotaPercent:   nil,
			MemoryLimitGB:     nil,
			GPUVisibleIndices: nil,
		})
		indexByLocal[local] = len(out) - 1
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.TrimSpace(out[i].LocalUsername) < strings.TrimSpace(out[j].LocalUsername)
	})
	return out, nil
}

func (s *Server) handleUserAccountsList(c *gin.Context) {
	billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	rows, err := s.store.ListUserNodeAccountsByBilling(c.Request.Context(), billing, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.annotateUserNodeAccountsIdentityState(c.Request.Context(), rows); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	cooldown, err := s.store.GetUserNodeBindCooldown(c.Request.Context(), billing)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	activeChallenge, hasActive, err := s.store.GetLatestActiveUserBindChallenge(c.Request.Context(), billing, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	activePayload := gin.H(nil)
	if hasActive {
		activePayload = gin.H{
			"challenge_id":      activeChallenge.ChallengeID,
			"request_id":        activeChallenge.RequestID,
			"node_id":           activeChallenge.NodeID,
			"local_username":    activeChallenge.LocalUsername,
			"status":            activeChallenge.Status,
			"expires_at":        activeChallenge.ExpiresAt,
			"challenge_token":   activeChallenge.ChallengeToken,
			"claim_command":     fmt.Sprintf("gpuops-claim %s", activeChallenge.ChallengeToken),
			"failure_processed": activeChallenge.FailureProcessed,
		}
	}
	mappedNodeInfos, err := s.buildUserMappedNodeInfos(c.Request.Context(), rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"accounts":          rows,
		"active_challenge":  activePayload,
		"bind_cooldown":     cooldown,
		"mapped_node_infos": mappedNodeInfos,
	})
}

func (s *Server) handleUserProvisionMessagesList(c *gin.Context) {
	billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	limit := parseLimit(c.Query("limit"), 100, 1000)
	rows, err := s.store.ListUserProvisionMessages(c.Request.Context(), billing, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"messages": rows})
}

func (s *Server) handleUserProvisionMessageDecryptStart(c *gin.Context) {
	billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param("id")), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "message_id 不合法"})
		return
	}
	msg, err := s.store.MarkUserProvisionMessageDecryptStarted(c.Request.Context(), billing, id, time.Now())
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			c.JSON(http.StatusNotFound, gin.H{"error": "密钥通知不存在"})
			return
		case errors.Is(err, errProvisionMessageDestroyed):
			c.JSON(http.StatusGone, gin.H{"error": "该密钥通知已销毁，请联系管理员重新下发"})
			return
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"message": msg,
	})
}

func (s *Server) handleUserAccountsUpsert(c *gin.Context) {
	billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	var req userAccountUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	req.Message = strings.TrimSpace(req.Message)
	if req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	reserved, reservedMsg, err := s.validateAdminReservedNodeMapping(c.Request.Context(), req.NodeID, req.LocalUsername, billing)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if reserved {
		c.JSON(http.StatusForbidden, gin.H{
			"error":          reservedMsg,
			"reason":         "admin_local_username_reserved",
			"node_id":        req.NodeID,
			"local_username": req.LocalUsername,
		})
		return
	}
	policy, err := s.store.GetNodeBindSecurityPolicy(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	challengeToken, err := randomTokenURLSafe(24)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 challenge token 失败"})
		return
	}
	var challenge UserNodeBindChallenge
	now := time.Now()
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var txErr error
		challenge, txErr = s.store.CreateUserBindChallengeTx(
			c.Request.Context(),
			tx,
			billing,
			req.NodeID,
			req.LocalUsername,
			req.Message,
			challengeToken,
			now,
			policy,
		)
		return txErr
	}); err != nil {
		var conflictErr *NodeAccountOwnershipConflictError
		if errors.As(err, &conflictErr) {
			c.JSON(http.StatusConflict, gin.H{
				"error":          fmt.Sprintf("节点 %s 的账号 %s 已被绑定，禁止换绑。请先提交解绑申请并等待管理员审批。", conflictErr.NodeID, conflictErr.LocalUsername),
				"reason":         "mapping_exists_other_user",
				"node_id":        conflictErr.NodeID,
				"local_username": conflictErr.LocalUsername,
			})
			return
		}
		var cooldownErr *NodeBindCooldownError
		if errors.As(err, &cooldownErr) {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":          fmt.Sprintf("绑定失败后冷却中，请于 %s 后再申请", formatDisplayTimeInBeijing(cooldownErr.CooldownUntil)),
				"reason":         "bind_cooldown_active",
				"cooldown_until": cooldownErr.CooldownUntil,
			})
			return
		}
		var busyErr *NodeBindTargetBusyError
		if errors.As(err, &busyErr) {
			c.JSON(http.StatusConflict, gin.H{
				"error":             "该节点账号当前已有进行中的绑定 challenge（先到先得），请稍后再试",
				"reason":            "mapping_target_busy",
				"node_id":           busyErr.NodeID,
				"local_username":    busyErr.LocalUsername,
				"active_expires_at": busyErr.Challenge.ExpiresAt,
			})
			return
		}
		var activeErr *NodeBindActiveChallengeError
		if errors.As(err, &activeErr) {
			c.JSON(http.StatusConflict, gin.H{
				"error":                  fmt.Sprintf("你当前已有进行中的绑定 challenge（%s/%s），同一时间只能存在一个 challenge", activeErr.Challenge.NodeID, activeErr.Challenge.LocalUsername),
				"reason":                 "bind_active_challenge_exists",
				"active_challenge_id":    activeErr.Challenge.ChallengeID,
				"active_challenge_node":  activeErr.Challenge.NodeID,
				"active_challenge_local": activeErr.Challenge.LocalUsername,
				"active_expires_at":      activeErr.Challenge.ExpiresAt,
				"claim_command":          fmt.Sprintf("gpuops-claim %s", activeErr.Challenge.ChallengeToken),
			})
			return
		}
		if errors.Is(err, errNodeBindAlreadyBound) {
			c.JSON(http.StatusConflict, gin.H{
				"error":          "该节点账号已经有绑定，不能重复绑定，请联系管理员处理",
				"reason":         "mapping_exists_same_user",
				"node_id":        req.NodeID,
				"local_username": req.LocalUsername,
			})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	challengeReason := fmt.Sprintf("平台账号 %s 申请绑定 challenge 窗口（%d秒）", billing, policy.ChallengeWindowSeconds)
	if s.enqueueCPUQuotaAction(req.NodeID, req.LocalUsername, policy.TrialCPUQuotaPercent, challengeReason+"：临时 CPU 限速", true) {
		// no-op
	}
	if memoryAction, ok := s.nextMemoryLimitAction(req.NodeID, req.LocalUsername, policy.TrialMemoryLimitGB, challengeReason+"：临时内存限额", true); ok {
		s.enqueueNodeAction(req.NodeID, memoryAction)
	}
	if policy.TrialGPUBlocked {
		s.enqueueNodeAction(req.NodeID, Action{
			Type:     "block_user",
			Username: req.LocalUsername,
			Reason:   challengeReason + "：临时隐藏 GPU",
		})
	}
	s.enqueueNodeAction(req.NodeID, Action{
		Type:   "force_sync",
		Reason: challengeReason + "：刷新 SSH 校验缓存",
	})

	c.JSON(http.StatusOK, gin.H{
		"ok": true,
		"challenge": gin.H{
			"challenge_id":    challenge.ChallengeID,
			"request_id":      challenge.RequestID,
			"node_id":         challenge.NodeID,
			"local_username":  challenge.LocalUsername,
			"status":          challenge.Status,
			"expires_at":      challenge.ExpiresAt,
			"challenge_token": challenge.ChallengeToken,
			"claim_command":   fmt.Sprintf("gpuops-claim %s", challenge.ChallengeToken),
		},
		"policy": policy,
	})
}

func (s *Server) handleUserAccountsUpdate(c *gin.Context) {
	c.JSON(http.StatusForbidden, gin.H{
		"error":  "不允许自助换绑。请先提交解绑申请，管理员审批通过后再发起新绑定。",
		"reason": "mapping_rebind_forbidden",
	})
}

func (s *Server) handleUserAccountsDelete(c *gin.Context) {
	billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	reason := strings.TrimSpace(c.Query("reason"))
	if nodeID == "" || localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	if utf8.RuneCountInString(reason) < 10 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "解绑理由至少 10 个字"})
		return
	}
	var requestID int
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var txErr error
		requestID, txErr = s.store.CreateUserRequestTx(c.Request.Context(), tx, "unbind", billing, nodeID, localUsername, reason)
		return txErr
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"request_id": requestID,
		"message":    "解绑申请已提交，等待管理员审核",
	})
}

type adminAccountUpsertReq struct {
	BillingUsername string `json:"billing_username"`
	NodeID          string `json:"node_id"`
	LocalUsername   string `json:"local_username"`
}

type adminAccountUpdateReq struct {
	OldBillingUsername string `json:"old_billing_username"`
	OldNodeID          string `json:"old_node_id"`
	OldLocalUsername   string `json:"old_local_username"`
	NewBillingUsername string `json:"new_billing_username"`
	NewNodeID          string `json:"new_node_id"`
	NewLocalUsername   string `json:"new_local_username"`
}

type adminAccountProvisionReq struct {
	BillingUsername          string `json:"billing_username"`
	NodeID                   string `json:"node_id"`
	LocalUsername            string `json:"local_username"`
	SSHHost                  string `json:"ssh_host"`
	SSHPort                  int    `json:"ssh_port"`
	RotateKey                bool   `json:"rotate_key"`
	ConfirmExistingLocalUser bool   `json:"confirm_existing_local_user"`
}

type toolProvisionDecryptReq struct {
	EncryptedPayload string `json:"encrypted_payload"`
	DecryptCode      string `json:"decrypt_code"`
}

type adminAccountDisableReq struct {
	BillingUsername string `json:"billing_username"`
	NodeID          string `json:"node_id"`
	LocalUsername   string `json:"local_username"`
	Reason          string `json:"reason"`
}

type adminAccountEnableReq struct {
	BillingUsername string `json:"billing_username"`
	NodeID          string `json:"node_id"`
	LocalUsername   string `json:"local_username"`
	Reason          string `json:"reason"`
}

type adminAccountUnbindRequestCreateReq struct {
	BillingUsername string `json:"billing_username"`
	NodeID          string `json:"node_id"`
	LocalUsername   string `json:"local_username"`
	Reason          string `json:"reason"`
}

type adminBindCooldownUnfreezeReq struct {
	BillingUsername string `json:"billing_username"`
}

func (s *Server) handleAdminBindPolicyGet(c *gin.Context) {
	policy, err := s.store.GetNodeBindSecurityPolicy(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, policy)
}

func (s *Server) handleAdminBindPolicySet(c *gin.Context) {
	var req NodeBindSecurityPolicy
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.store.UpsertNodeBindSecurityPolicy(c.Request.Context(), req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	policy, err := s.store.GetNodeBindSecurityPolicy(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "policy": policy})
}

func (s *Server) handleAdminBindCooldownsList(c *gin.Context) {
	activeOnly := true
	if v := strings.TrimSpace(c.Query("active_only")); v != "" {
		vv := strings.ToLower(v)
		activeOnly = vv != "0" && vv != "false" && vv != "no" && vv != "off"
	}
	limit := parseLimit(c.Query("limit"), 500, 5000)
	rows, err := s.store.ListUserNodeBindCooldowns(c.Request.Context(), activeOnly, limit, nowInBeijing())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"rows": rows})
}

func (s *Server) handleAdminBindCooldownUnfreeze(c *gin.Context) {
	var req adminBindCooldownUnfreezeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	if req.BillingUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "billing_username 不能为空"})
		return
	}
	cooldown, err := s.store.ClearUserNodeBindCooldown(c.Request.Context(), req.BillingUsername, nowInBeijing())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "cooldown": cooldown})
}

func (s *Server) handleAdminAccountsList(c *gin.Context) {
	billing := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	rows, err := s.store.ListUserNodeAccountsWithFilter(c.Request.Context(), billing, nodeID, localUsername, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.annotateUserNodeAccountsIdentityState(c.Request.Context(), rows); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"accounts": rows})
}

func (s *Server) handleAdminAccountsNotReadyList(c *gin.Context) {
	statusFilter := strings.TrimSpace(c.Query("status"))
	if statusFilter == "" {
		statusFilter = "all"
	}
	switch statusFilter {
	case "all", "initializing", "failed":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status 仅支持 all/initializing/failed"})
		return
	}
	limit := parseLimit(c.Query("limit"), 5000, 20000)
	rows, err := s.store.ListUserNodeAccountsWithFilter(c.Request.Context(), "", "", "", limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.annotateUserNodeAccountsIdentityState(c.Request.Context(), rows); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	accounts, totalNotReady, totalInitializing, totalFailed := summarizeUserNodeAccountReadiness(rows, statusFilter)
	c.JSON(http.StatusOK, gin.H{
		"status":             statusFilter,
		"total_not_ready":    totalNotReady,
		"total_initializing": totalInitializing,
		"total_failed":       totalFailed,
		"accounts":           accounts,
	})
}

func (s *Server) handleAdminAccountProvisionLogs(c *gin.Context) {
	billing := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	rows, err := s.store.ListAccountProvisionLogs(c.Request.Context(), billing, nodeID, localUsername, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"logs": rows})
}

func (s *Server) handleAdminUnbindRecordsList(c *gin.Context) {
	billing := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	status := strings.TrimSpace(c.Query("status"))
	sourceType := strings.TrimSpace(c.Query("source_type"))
	limit := parseLimit(c.Query("limit"), 300, 5000)
	rows, err := s.store.ListUserNodeUnbindRecords(
		c.Request.Context(),
		billing,
		nodeID,
		localUsername,
		status,
		sourceType,
		limit,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"records": rows})
}

func (s *Server) handleAdminAccountUnbindRequestCreate(c *gin.Context) {
	var req adminAccountUnbindRequestCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	if utf8.RuneCountInString(req.Reason) < 10 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "解绑理由至少 10 个字"})
		return
	}
	mappedBilling, mapped, err := s.store.ResolveBillingUsername(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !mapped {
		c.JSON(http.StatusNotFound, gin.H{"error": "该节点账号映射不存在"})
		return
	}
	if req.BillingUsername != "" && req.BillingUsername != mappedBilling {
		c.JSON(http.StatusBadRequest, gin.H{"error": "映射校验失败：该节点账号不属于指定平台账号"})
		return
	}
	requestReason := req.Reason
	operator := s.currentOperator(c)
	var requestID int
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var txErr error
		requestID, txErr = s.store.CreateUserRequestTx(
			c.Request.Context(),
			tx,
			"unbind",
			mappedBilling,
			req.NodeID,
			req.LocalUsername,
			requestReason,
		)
		return txErr
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"request_id":       requestID,
		"billing_username": mappedBilling,
		"node_id":          req.NodeID,
		"local_username":   req.LocalUsername,
		"message":          fmt.Sprintf("已由管理员 %s 代提交解绑申请，等待审批", operator),
	})
}

func (s *Server) handleAdminAccountMappingRisks(c *gin.Context) {
	days := parseLimit(c.Query("days"), 30, 365)
	minSwitches := parseLimit(c.Query("min_switches"), 2, 100)
	limit := parseLimit(c.Query("limit"), 300, 5000)
	rows, err := s.store.ListUserNodeAccountMappingRisks(c.Request.Context(), days, minSwitches, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"days":           days,
		"min_switches":   minSwitches,
		"total_risky":    len(rows),
		"risky_accounts": rows,
	})
}

type adminAccountMappingRiskClearReq struct {
	NodeID        string `json:"node_id"`
	LocalUsername string `json:"local_username"`
}

func (s *Server) handleAdminAccountMappingRiskClear(c *gin.Context) {
	var req adminAccountMappingRiskClearReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	if req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	operator := s.currentOperator(c)
	if err := s.store.ClearUserNodeAccountMappingRisk(c.Request.Context(), req.NodeID, req.LocalUsername, operator); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        req.NodeID,
		"local_username": req.LocalUsername,
	})
}

func (s *Server) handleAdminAccountsUpsert(c *gin.Context) {
	var req adminAccountUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	reserved, reservedMsg, err := s.validateAdminReservedNodeMapping(c.Request.Context(), req.NodeID, req.LocalUsername, req.BillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if reserved {
		c.JSON(http.StatusForbidden, gin.H{
			"error":            reservedMsg,
			"reason":           "admin_local_username_reserved",
			"billing_username": req.BillingUsername,
			"node_id":          req.NodeID,
			"local_username":   req.LocalUsername,
		})
		return
	}
	localUserKnown, err := s.store.IsNodeLocalUserKnown(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验节点本地账号失败: " + err.Error()})
		return
	}
	if !localUserKnown {
		c.JSON(http.StatusConflict, gin.H{
			"error":          fmt.Sprintf("节点 %s 的最新快照中不存在账号 %s。新增映射不会创建 Linux 账号，请使用“账号开通”生成密钥并创建账号。", req.NodeID, req.LocalUsername),
			"reason":         "target_local_user_missing",
			"node_id":        req.NodeID,
			"local_username": req.LocalUsername,
		})
		return
	}
	platformUID, err := s.ensureBillingPlatformUID(c.Request.Context(), req.BillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "分配平台 UID 失败: " + err.Error()})
		return
	}
	if owner, err := s.ensureTargetPlatformUIDAvailable(c.Request.Context(), req.NodeID, req.LocalUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验节点 UID 占用失败: " + err.Error()})
		return
	} else if owner != "" {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf(
				"平台 UID %d 在节点 %s 上仍属于账号 %s，不能把映射直接改为 %s。请先处理旧节点账号，或为目标账号选择未冲突的统一 UID。",
				platformUID, req.NodeID, owner, req.LocalUsername,
			),
			"reason":             "target_uid_owned_by_other_local_user",
			"platform_uid":       platformUID,
			"uid_owner_username": owner,
		})
		return
	}
	if err := s.ensureSharedWorkspaceDirsOnController(c.Request.Context(), req.NodeID, req.BillingUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "准备共享工作目录失败: " + err.Error()})
		return
	}
	operator := s.currentOperator(c)
	if _, err = s.store.UpsertUserNodeAccountAndQueueActionWithAudit(
		c.Request.Context(),
		req.NodeID,
		req.LocalUsername,
		req.BillingUsername,
		operator,
		"admin",
		"管理员新增/更新节点账号映射",
		Action{
			Type:                    nodeAccountActionType,
			Username:                req.LocalUsername,
			SharedWorkspaceUsername: req.BillingUsername,
			TargetUID:               platformUID,
			TargetPrimaryGID:        platformUID,
			Reason:                  fmt.Sprintf("管理员 %s 新增/更新映射后对齐节点账号 UID/GID", operator),
		},
	); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.enqueueDefaultNodeDiskQuotaForMapping(
		c.Request.Context(),
		req.NodeID,
		req.LocalUsername,
		req.BillingUsername,
		operator,
		fmt.Sprintf("管理员 %s 新增/更新映射后自动应用节点默认磁盘配额", operator),
		10,
	); err != nil {
		log.Printf("enqueue default disk quota after account upsert failed node=%s local=%s billing=%s err=%v", req.NodeID, req.LocalUsername, req.BillingUsername, err)
	}
	s.enqueueNodeAction(req.NodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 新增/更新映射后刷新节点本地用户缓存", operator),
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "platform_uid": platformUID})
}

func (s *Server) handleAdminAccountsUpdate(c *gin.Context) {
	var req adminAccountUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.OldBillingUsername = strings.TrimSpace(req.OldBillingUsername)
	req.OldNodeID = strings.TrimSpace(req.OldNodeID)
	req.OldLocalUsername = strings.TrimSpace(req.OldLocalUsername)
	req.NewBillingUsername = strings.TrimSpace(req.NewBillingUsername)
	req.NewNodeID = strings.TrimSpace(req.NewNodeID)
	req.NewLocalUsername = strings.TrimSpace(req.NewLocalUsername)
	reserved, reservedMsg, err := s.validateAdminReservedNodeMapping(c.Request.Context(), req.NewNodeID, req.NewLocalUsername, req.NewBillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if reserved {
		c.JSON(http.StatusForbidden, gin.H{
			"error":            reservedMsg,
			"reason":           "admin_local_username_reserved",
			"billing_username": req.NewBillingUsername,
			"node_id":          req.NewNodeID,
			"local_username":   req.NewLocalUsername,
		})
		return
	}
	localUserKnown, err := s.store.IsNodeLocalUserKnown(c.Request.Context(), req.NewNodeID, req.NewLocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验目标节点账号失败: " + err.Error()})
		return
	}
	if !localUserKnown {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf(
				"节点 %s 的最新快照中不存在账号 %s。编辑映射只会改数据库，不会把 %s 重命名成 %s；旧映射未修改。请先使用“账号开通”创建 %s。",
				req.NewNodeID, req.NewLocalUsername, req.OldLocalUsername, req.NewLocalUsername, req.NewLocalUsername,
			),
			"reason":             "target_local_user_missing",
			"old_node_id":        req.OldNodeID,
			"old_local_username": req.OldLocalUsername,
			"node_id":            req.NewNodeID,
			"local_username":     req.NewLocalUsername,
		})
		return
	}
	platformUID, err := s.ensureBillingPlatformUID(c.Request.Context(), req.NewBillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "分配平台 UID 失败: " + err.Error()})
		return
	}
	if owner, err := s.ensureTargetPlatformUIDAvailable(c.Request.Context(), req.NewNodeID, req.NewLocalUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验目标节点 UID 占用失败: " + err.Error()})
		return
	} else if owner != "" {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf(
				"平台 UID %d 在节点 %s 上仍属于账号 %s，不能把 %s 直接改映射为 %s；旧映射未修改。Linux 上同一 UID 不能同时属于两个节点账号，请先处理旧账号。",
				platformUID, req.NewNodeID, owner, req.OldLocalUsername, req.NewLocalUsername,
			),
			"reason":             "target_uid_owned_by_other_local_user",
			"platform_uid":       platformUID,
			"uid_owner_username": owner,
		})
		return
	}
	if err := s.ensureSharedWorkspaceDirsOnController(c.Request.Context(), req.NewNodeID, req.NewBillingUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "准备共享工作目录失败: " + err.Error()})
		return
	}
	operator := s.currentOperator(c)
	if _, err := s.store.UpdateUserNodeAccountAndQueueActionWithAudit(
		c.Request.Context(),
		req.OldNodeID, req.OldLocalUsername, req.OldBillingUsername,
		req.NewNodeID, req.NewLocalUsername, req.NewBillingUsername,
		operator, "admin", "管理员修改节点账号映射",
		Action{
			Type:                    nodeAccountActionType,
			Username:                req.NewLocalUsername,
			SharedWorkspaceUsername: req.NewBillingUsername,
			TargetUID:               platformUID,
			TargetPrimaryGID:        platformUID,
			Reason:                  fmt.Sprintf("管理员 %s 修改映射后对齐节点账号 UID/GID", operator),
		},
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.enqueueDefaultNodeDiskQuotaForMapping(
		c.Request.Context(),
		req.NewNodeID,
		req.NewLocalUsername,
		req.NewBillingUsername,
		operator,
		fmt.Sprintf("管理员 %s 修改映射后自动应用节点默认磁盘配额", operator),
		10,
	); err != nil {
		log.Printf("enqueue default disk quota after account update failed node=%s local=%s billing=%s err=%v", req.NewNodeID, req.NewLocalUsername, req.NewBillingUsername, err)
	}
	s.enqueueNodeAction(req.NewNodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 修改映射后刷新节点本地用户缓存", operator),
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "platform_uid": platformUID})
}

func (s *Server) handleAdminAccountsDelete(c *gin.Context) {
	billing := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	reason := strings.TrimSpace(c.Query("reason"))
	if nodeID == "" || localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	if utf8.RuneCountInString(reason) < 10 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "解绑理由至少 10 个字"})
		return
	}
	operator := s.currentOperator(c)
	resolvedBilling, err := s.store.AdminForceUnbindUserNodeAccountWithRecord(
		c.Request.Context(),
		nodeID,
		localUsername,
		billing,
		operator,
		reason,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kill_all_processes",
		Username: localUsername,
		Reason:   fmt.Sprintf("管理员 %s 强制解绑节点账号映射：强制终止该账号全部进程", operator),
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kick_ssh_user",
		Username: localUsername,
		Reason:   fmt.Sprintf("管理员 %s 强制解绑节点账号映射：强制断开 SSH 会话", operator),
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 强制解绑节点账号映射：立即刷新节点 SSH 策略缓存", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"billing_username": resolvedBilling,
		"node_id":          nodeID,
		"local_username":   localUsername,
		"message":          "已强制解绑，并记录到解绑记录",
	})
}

func (s *Server) handleAdminAccountDisable(c *gin.Context) {
	var req adminAccountDisableReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}

	mappedBilling, mapped, err := s.store.ResolveBillingUsername(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !mapped {
		c.JSON(http.StatusNotFound, gin.H{"error": "该节点账号映射不存在"})
		return
	}
	if req.BillingUsername != "" && req.BillingUsername != mappedBilling {
		c.JSON(http.StatusBadRequest, gin.H{"error": "映射校验失败：该节点账号不属于指定平台账号"})
		return
	}

	operator := s.currentOperator(c)
	reason := req.Reason
	if reason == "" {
		reason = fmt.Sprintf("管理员 %s 禁用了该节点账号映射", operator)
	}
	entries := []sshListEntry{{
		NodeID:                 req.NodeID,
		LocalUsername:          req.LocalUsername,
		SourceType:             "platform",
		SourcePlatformUsername: mappedBilling,
	}}
	result, err := s.upsertBlacklistEntries(c.Request.Context(), entries, operator, reason)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	s.enqueueNodeAction(req.NodeID, Action{
		Type:     "kill_all_processes",
		Username: req.LocalUsername,
		Reason:   fmt.Sprintf("管理员 %s 禁用映射：强制终止该账号所有进程", operator),
	})
	s.enqueueNodeAction(req.NodeID, Action{
		Type:     "kick_ssh_user",
		Username: req.LocalUsername,
		Reason:   fmt.Sprintf("管理员 %s 禁用映射：强制断开 SSH 会话", operator),
	})
	s.enqueueNodeAction(req.NodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 禁用映射，立即刷新节点 SSH 策略缓存", operator),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":                        true,
		"billing_username":          mappedBilling,
		"node_id":                   req.NodeID,
		"local_username":            req.LocalUsername,
		"blacklisted":               true,
		"killed_processes":          true,
		"kicked_ssh":                true,
		"removed_from_whitelist":    result.RemovedFromWhitelist,
		"removed_from_exemptions":   result.RemovedFromExemptions,
		"message":                   "已禁用该节点账号映射，并下发强制下线与进程终止指令",
		"blacklist_reason_recorded": reason,
	})
}

func (s *Server) handleAdminAccountEnable(c *gin.Context) {
	var req adminAccountEnableReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}

	mappedBilling, mapped, err := s.store.ResolveBillingUsername(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !mapped {
		c.JSON(http.StatusNotFound, gin.H{"error": "该节点账号映射不存在"})
		return
	}
	if req.BillingUsername != "" && req.BillingUsername != mappedBilling {
		c.JSON(http.StatusBadRequest, gin.H{"error": "映射校验失败：该节点账号不属于指定平台账号"})
		return
	}

	rows, err := s.store.ListBlacklist(c.Request.Context(), req.NodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exactBlacklisted := false
	for _, r := range rows {
		if strings.TrimSpace(r.NodeID) == req.NodeID && strings.TrimSpace(r.LocalUsername) == req.LocalUsername {
			exactBlacklisted = true
			break
		}
	}
	if !exactBlacklisted {
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"billing_username": mappedBilling,
			"node_id":          req.NodeID,
			"local_username":   req.LocalUsername,
			"unblacklisted":    false,
			"message":          "该映射当前未被禁用",
		})
		return
	}

	_ = s.store.DeleteBlacklistExact(c.Request.Context(), req.NodeID, req.LocalUsername)
	_ = s.store.DeleteSSHListSource(c.Request.Context(), "blacklist", req.NodeID, req.LocalUsername)

	operator := s.currentOperator(c)
	reason := req.Reason
	if reason == "" {
		reason = fmt.Sprintf("管理员 %s 解除禁用该节点账号映射", operator)
	}
	s.enqueueNodeAction(req.NodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("%s：立即刷新节点 SSH 策略缓存", reason),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"billing_username": mappedBilling,
		"node_id":          req.NodeID,
		"local_username":   req.LocalUsername,
		"unblacklisted":    true,
		"message":          "已解除禁用并刷新节点 SSH 策略缓存",
	})
}

func (s *Server) handleAdminAccountProvision(c *gin.Context) {
	var req adminAccountProvisionReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.BillingUsername = strings.TrimSpace(req.BillingUsername)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.LocalUsername = strings.TrimSpace(req.LocalUsername)
	req.SSHHost = strings.TrimSpace(req.SSHHost)
	if req.BillingUsername == "" || req.NodeID == "" || req.LocalUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "平台账号、节点编号、节点账号不能为空"})
		return
	}
	if !provisionLocalUsernamePattern.MatchString(req.LocalUsername) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "节点账号格式不合法：仅支持小写字母/数字/下划线/短横线，且必须以字母或下划线开头"})
		return
	}
	reserved, reservedMsg, err := s.validateAdminReservedNodeMapping(c.Request.Context(), req.NodeID, req.LocalUsername, req.BillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if reserved {
		c.JSON(http.StatusForbidden, gin.H{
			"error":            reservedMsg,
			"reason":           "admin_local_username_reserved",
			"billing_username": req.BillingUsername,
			"node_id":          req.NodeID,
			"local_username":   req.LocalUsername,
		})
		return
	}

	userAcc, err := s.store.GetUserAccountByUsername(c.Request.Context(), req.BillingUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "平台账号不存在，或该账号不是可接收邮件的普通平台用户"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	userEmail := strings.TrimSpace(userAcc.Email)
	if userEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该平台账号未配置邮箱，无法发送密钥邮件"})
		return
	}
	platformUID, err := s.ensureBillingPlatformUID(c.Request.Context(), req.BillingUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "分配平台 UID 失败: " + err.Error()})
		return
	}
	if owner, err := s.ensureTargetPlatformUIDAvailable(c.Request.Context(), req.NodeID, req.LocalUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验节点 UID 占用失败: " + err.Error()})
		return
	} else if owner != "" {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf(
				"平台 UID %d 在节点 %s 上仍属于账号 %s，无法创建或对齐 %s。若这是账号改名（例如 alice → alice2），请先在节点上安全迁移/删除旧账号，再重新开通。",
				platformUID, req.NodeID, owner, req.LocalUsername,
			),
			"reason":             "target_uid_owned_by_other_local_user",
			"platform_uid":       platformUID,
			"uid_owner_username": owner,
		})
		return
	}
	if err := s.ensureSharedWorkspaceDirsOnController(c.Request.Context(), req.NodeID, req.BillingUsername, platformUID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "准备共享工作目录失败: " + err.Error()})
		return
	}

	node, err := s.store.GetNodeStatus(c.Request.Context(), req.NodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// 开通前做节点可用性预检：避免节点未部署/未升级时仍下发密钥，造成“看似成功、实际失败”。
	lastReportAt := node.LastSeenAt
	if node.LastReportTS.After(lastReportAt) {
		lastReportAt = node.LastReportTS
	}
	if node.UpdatedAt.After(lastReportAt) {
		lastReportAt = node.UpdatedAt
	}
	if lastReportAt.IsZero() {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":   "节点当前没有有效上报记录，可能未部署或未启动 gpu-node-agent，暂不能开通账号",
			"node_id": req.NodeID,
		})
		return
	}
	intervalSec := node.IntervalSeconds
	if intervalSec <= 0 {
		intervalSec = s.cfg.SampleIntervalSeconds
	}
	if intervalSec <= 0 {
		intervalSec = 60
	}
	maxLag := time.Duration(intervalSec*3) * time.Second
	if maxLag < 3*time.Minute {
		maxLag = 3 * time.Minute
	}
	if maxLag > 15*time.Minute {
		maxLag = 15 * time.Minute
	}
	if time.Since(lastReportAt) > maxLag {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": fmt.Sprintf(
				"节点最近上报时间为 %s，已超过可接受离线窗口（%s），请先确认节点在线并完成 agent 部署/升级",
				formatRFC3339InBeijing(lastReportAt),
				maxLag.String(),
			),
			"node_id":        req.NodeID,
			"last_report_at": lastReportAt,
		})
		return
	}
	localUsersSnapshot, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), req.NodeID, 1)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验节点本地用户清单失败: " + err.Error()})
		return
	}
	if len(localUsersSnapshot) == 0 {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":   "节点未上报本地用户清单，可能未部署或未升级到支持开通的 agent 版本，请先升级节点并等待一次上报后再试",
			"node_id": req.NodeID,
		})
		return
	}
	localUserKnown, err := s.store.IsNodeLocalUserKnown(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "校验节点本地账号是否已存在失败: " + err.Error()})
		return
	}

	mappedBilling, mapped, err := s.store.ResolveBillingUsername(c.Request.Context(), req.NodeID, req.LocalUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	wasReissued := false
	if mapped {
		mappedBilling = strings.TrimSpace(mappedBilling)
		if mappedBilling != "" && mappedBilling != req.BillingUsername {
			c.JSON(http.StatusConflict, gin.H{
				"error":                   fmt.Sprintf("节点 %s 的账号 %s 已绑定到平台账号 %s，请更换节点账号名或先调整映射", req.NodeID, req.LocalUsername, mappedBilling),
				"reason":                  "mapping_exists_other_user",
				"node_id":                 req.NodeID,
				"local_username":          req.LocalUsername,
				"mapped_billing_username": mappedBilling,
			})
			return
		}
		if !req.RotateKey {
			displayBilling := req.BillingUsername
			if mappedBilling != "" {
				displayBilling = mappedBilling
			}
			c.JSON(http.StatusConflict, gin.H{
				"error":                   fmt.Sprintf("节点 %s 的账号 %s 已绑定到平台账号 %s。若该用户丢失密钥，请确认“重新生成新密钥并重发”。", req.NodeID, req.LocalUsername, displayBilling),
				"reason":                  "mapping_exists_same_user",
				"node_id":                 req.NodeID,
				"local_username":          req.LocalUsername,
				"mapped_billing_username": displayBilling,
			})
			return
		}
		wasReissued = true
	}
	if localUserKnown && !mapped && !req.ConfirmExistingLocalUser {
		c.JSON(http.StatusConflict, gin.H{
			"error":          fmt.Sprintf("节点 %s 已存在本地账号 %s，但平台尚未建立映射。继续开通会复用该本地账号，并用新生成的公钥覆盖该账号 authorized_keys。请确认后重试。", req.NodeID, req.LocalUsername),
			"reason":         "local_user_exists_unmapped",
			"node_id":        req.NodeID,
			"local_username": req.LocalUsername,
		})
		return
	}

	sshPort := inferSSHPort(req.NodeID, req.SSHPort)
	sshHost := strings.TrimSpace(req.SSHHost)
	if sshHost == "" {
		sshHost = strings.TrimSpace(node.NodeIP)
	}
	if sshHost == "" {
		sshHost = "<请向管理员确认节点IP>"
	}

	keyCtx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()
	privateKey, publicKey, err := generateOpenSSHEd25519KeyPair(keyCtx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 ed25519 密钥失败: " + err.Error()})
		return
	}

	decryptCode, err := randomDecryptCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成密钥提取码失败: " + err.Error()})
		return
	}
	encryptedPayload, err := buildEncryptedPrivateKeyPayload(
		privateKey,
		decryptCode,
		req.NodeID,
		req.LocalUsername,
		req.BillingUsername,
		sshHost,
		sshPort,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密私钥失败: " + err.Error()})
		return
	}

	operator := s.currentOperator(c)
	upsertReason := "管理员开通节点账号并写入映射"
	if wasReissued {
		upsertReason = "管理员重新生成密钥并刷新节点账号映射"
	}
	provisionAction := Action{
		Type:                    nodeAccountActionType,
		Username:                req.LocalUsername,
		PublicKey:               publicKey,
		SharedWorkspaceUsername: req.BillingUsername,
		TargetUID:               platformUID,
		TargetPrimaryGID:        platformUID,
		Reason: func() string {
			if wasReissued {
				return fmt.Sprintf("管理员 %s 重新生成节点账号密钥，并刷新平台账号 %s 的 authorized_keys", operator, req.BillingUsername)
			}
			return fmt.Sprintf("管理员 %s 开通节点账号，并分配给平台账号 %s", operator, req.BillingUsername)
		}(),
	}
	var provisionJobID int64
	if provisionJobID, err = s.store.UpsertUserNodeAccountAndQueueActionWithAudit(
		c.Request.Context(),
		req.NodeID,
		req.LocalUsername,
		req.BillingUsername,
		operator,
		"admin",
		upsertReason,
		provisionAction,
	); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.enqueueDefaultNodeDiskQuotaForMapping(
		c.Request.Context(),
		req.NodeID,
		req.LocalUsername,
		req.BillingUsername,
		operator,
		fmt.Sprintf("管理员 %s 开通节点账号后自动应用节点默认磁盘配额", operator),
		0,
	); err != nil {
		log.Printf("enqueue default disk quota after account provision failed node=%s local=%s billing=%s err=%v", req.NodeID, req.LocalUsername, req.BillingUsername, err)
	}
	s.enqueueNodeAction(req.NodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 开通了节点账号，要求节点立即同步本地用户清单", operator),
	})

	baseURL := inferRequestBaseURL(c)
	decryptPath := "/user/accounts?tool=key-decryptor"
	decryptURL := decryptPath
	if baseURL != "" {
		decryptURL = baseURL + decryptPath
	}
	fileName := fmt.Sprintf("%d_%s.txt", sshPort, req.LocalUsername)
	sshCommand := fmt.Sprintf("ssh -i %s %s@%s -p %d", fileName, req.LocalUsername, sshHost, sshPort)
	noticeErrMsg := ""
	if err := s.store.InsertUserProvisionMessage(
		c.Request.Context(),
		req.BillingUsername,
		req.NodeID,
		req.LocalUsername,
		encryptedPayload,
		decryptPath,
		sshHost,
		sshPort,
		fileName,
		sshCommand,
		userEmail,
		operator,
	); err != nil {
		noticeErrMsg = "平台内密钥通知写入失败: " + err.Error()
	}

	mailSent := false
	mailErrMsg := ""
	settings, err := s.store.GetMailSettings(c.Request.Context(), s.cfg)
	if err != nil {
		mailErrMsg = "读取邮件配置失败: " + err.Error()
	} else {
		platformName := s.platformName(c.Request.Context())
		subject := fmt.Sprintf("【%s】节点账号已开通：%s@%s", platformName, req.LocalUsername, req.NodeID)
		body := strings.Join([]string{
			fmt.Sprintf("你好 %s（%s）：", strings.TrimSpace(userAcc.RealName), req.BillingUsername),
			"",
			"管理员已为你开通计算节点账号。",
			"私钥密文和解密步骤已发送到平台内（我的节点账号映射页面）。",
			"本邮件只发送提取码，用于和平台内密文组合解密。",
			"",
			"节点信息：",
			fmt.Sprintf("- 节点编号：%s", req.NodeID),
			fmt.Sprintf("- 节点账号：%s", req.LocalUsername),
			fmt.Sprintf("- SSH 地址：%s:%d", sshHost, sshPort),
			fmt.Sprintf("- 平台内解密入口：%s", decryptURL),
			"",
			"提取码（请妥善保管，不要外传）：",
			decryptCode,
			"",
			"注意：邮件不包含私钥密文，密文只在平台内展示。",
		}, "\n")
		if err := sendPlainTextMail(settings, userEmail, subject, body); err != nil {
			mailErrMsg = "发送邮件失败: " + err.Error()
		} else {
			mailSent = true
		}
	}
	logErrMsg := ""
	if err := s.store.InsertAccountProvisionLog(
		c.Request.Context(),
		req.BillingUsername,
		req.NodeID,
		req.LocalUsername,
		userEmail,
		sshHost,
		sshPort,
		fileName,
		mailSent,
		mailErrMsg,
		operator,
	); err != nil {
		logErrMsg = "开通历史记录写入失败: " + err.Error()
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":                 true,
		"node_id":            req.NodeID,
		"local_username":     req.LocalUsername,
		"billing_username":   req.BillingUsername,
		"platform_uid":       platformUID,
		"provision_job_id":   provisionJobID,
		"reissued_key":       wasReissued,
		"local_user_existed": localUserKnown,
		"email":              userEmail,
		"ssh_host":           sshHost,
		"ssh_port":           sshPort,
		"download_filename":  fileName,
		"ssh_command":        sshCommand,
		"decrypt_url":        decryptURL,
		"decrypt_code":       decryptCode,
		"encrypted_payload":  encryptedPayload,
		"mail_sent":          mailSent,
		"mail_error":         mailErrMsg,
		"log_error":          logErrMsg,
		"notice_error":       noticeErrMsg,
		"message": func() string {
			if wasReissued {
				return "新密钥重发指令已下发，节点将在下一个心跳周期内刷新账号公钥"
			}
			return "节点账号开通指令已下发，节点将在下一个心跳周期内创建账号并写入公钥"
		}(),
	})
}

func (s *Server) handleToolProvisionDecrypt(c *gin.Context) {
	var req toolProvisionDecryptReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.EncryptedPayload = strings.TrimSpace(req.EncryptedPayload)
	if req.EncryptedPayload == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "encrypted_payload 不能为空"})
		return
	}
	if getAuthRole(c) == "user" {
		billing := strings.TrimSpace(fmt.Sprintf("%v", c.MustGet("auth_user")))
		_, err := s.store.MarkUserProvisionMessageDecryptStartedByPayload(c.Request.Context(), billing, req.EncryptedPayload, time.Now())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) || errors.Is(err, errProvisionMessageDestroyed) {
				c.JSON(http.StatusGone, gin.H{"error": "该密钥通知不存在或已销毁，请联系管理员重新下发"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	privateKey, env, err := decryptProvisionPrivateKeyPayload(req.EncryptedPayload, req.DecryptCode)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"private_key": privateKey,
		"envelope":    env,
	})
}

type sshListUpsertReq struct {
	NodeID           string                   `json:"node_id"`
	Usernames        []string                 `json:"usernames"`
	BillingUsernames []string                 `json:"billing_usernames"`
	PlatformAccounts []sshListPlatformAccount `json:"platform_accounts"`
	Reason           string                   `json:"reason"`
}

type sshListPlatformAccount struct {
	BillingUsername string `json:"billing_username"`
	NodeID          string `json:"node_id"`
	LocalUsername   string `json:"local_username"`
}

type sshListEntry struct {
	NodeID                 string
	LocalUsername          string
	SourceType             string
	SourcePlatformUsername string
}

func trimUniq(items []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(items))
	for _, it := range items {
		v := strings.TrimSpace(it)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func (s *Server) currentOperator(c *gin.Context) string {
	operator := "admin"
	if v, ok := c.Get("auth_user"); ok {
		if x, ok2 := v.(string); ok2 && strings.TrimSpace(x) != "" {
			operator = strings.TrimSpace(x)
		}
	}
	return operator
}

func (s *Server) ensurePowerUserCanManageRegularPlatformUser(c *gin.Context, username string) bool {
	if getAuthRole(c) != "power_user" {
		return true
	}
	acc, err := s.store.GetUserAccountByUsername(c.Request.Context(), username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "平台账号不存在"})
			return false
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return false
	}
	if strings.TrimSpace(acc.Role) != "user" {
		c.JSON(http.StatusForbidden, gin.H{"error": "高级用户仅可管理普通平台用户"})
		return false
	}
	return true
}

func (s *Server) isAdminAccountCached(ctx context.Context, username string, cache map[string]bool) (bool, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return false, nil
	}
	if cache != nil {
		if v, ok := cache[username]; ok {
			return v, nil
		}
	}
	isAdmin, err := s.store.IsAdminAccount(ctx, username)
	if err != nil {
		return false, err
	}
	if cache != nil {
		cache[username] = isAdmin
	}
	return isAdmin, nil
}

func (s *Server) isPrivilegedPlatformAccountCached(ctx context.Context, username string, cache map[string]bool) (bool, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return false, nil
	}
	if cache != nil {
		if v, ok := cache[username]; ok {
			return v, nil
		}
	}
	isPrivileged, err := s.store.IsPrivilegedAccount(ctx, username)
	if err != nil {
		return false, err
	}
	if cache != nil {
		cache[username] = isPrivileged
	}
	return isPrivileged, nil
}

func (s *Server) validateAdminReservedNodeMapping(ctx context.Context, nodeID string, localUsername string, billingUsername string) (bool, string, error) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	billingUsername = strings.TrimSpace(billingUsername)
	if nodeID == "" || localUsername == "" || billingUsername == "" {
		return false, "", nil
	}
	adminCache := map[string]bool{}
	targetIsAdmin, err := s.isAdminAccountCached(ctx, billingUsername, adminCache)
	if err != nil {
		return false, "", err
	}
	if targetIsAdmin {
		return false, "", nil
	}
	// 管理员账号同名的节点用户名仅允许管理员绑定，避免保留账号被普通用户占用。
	localIsAdminName, err := s.isAdminAccountCached(ctx, localUsername, adminCache)
	if err != nil {
		return false, "", err
	}
	if localIsAdminName {
		return true, fmt.Sprintf("节点 %s 的账号 %s 已被绑定，当前不可申请", nodeID, localUsername), nil
	}
	// 若该节点账号当前映射到管理员，也禁止改绑给非管理员。
	currentBilling, mapped, err := s.store.ResolveBillingUsername(ctx, nodeID, localUsername)
	if err != nil {
		return false, "", err
	}
	if mapped {
		currentBilling = strings.TrimSpace(currentBilling)
		if currentBilling != "" {
			currentIsAdmin, err := s.isAdminAccountCached(ctx, currentBilling, adminCache)
			if err != nil {
				return false, "", err
			}
			if currentIsAdmin {
				return true, fmt.Sprintf("节点 %s 的账号 %s 已被绑定，当前不可申请", nodeID, localUsername), nil
			}
		}
	}
	return false, "", nil
}

func (s *Server) shouldSkipAdminMappedDiskQuotaTarget(
	ctx context.Context,
	nodeID string,
	local NodeLocalUser,
	adminCache map[string]bool,
) (bool, error) {
	if local.AdminMapping {
		return true, nil
	}
	billing := strings.TrimSpace(local.PlatformUsername)
	if billing == "" {
		resolved, mapped, err := s.store.ResolveBillingUsername(ctx, nodeID, local.LocalUsername)
		if err != nil {
			return false, err
		}
		if !mapped {
			return false, nil
		}
		billing = strings.TrimSpace(resolved)
	}
	if billing == "" {
		return false, nil
	}
	return s.isPrivilegedPlatformAccountCached(ctx, billing, adminCache)
}

func (s *Server) ensurePowerUserCanOperateLocalUser(c *gin.Context, nodeID string, localUsername string, operation string) bool {
	if getAuthRole(c) != "power_user" {
		return true
	}
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return false
	}
	isAdminMapped, adminUsername, err := s.store.IsNodeLocalMappedToAdmin(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return false
	}
	if !isAdminMapped {
		return true
	}
	adminUsername = strings.TrimSpace(adminUsername)
	if adminUsername == "" {
		adminUsername = "管理员账号"
	}
	op := strings.TrimSpace(operation)
	if op == "" {
		op = "该操作"
	}
	c.JSON(http.StatusForbidden, gin.H{
		"error":          fmt.Sprintf("高级用户不能对管理员映射账号执行%s：节点 %s 用户 %s -> %s", op, nodeID, localUsername, adminUsername),
		"reason":         "admin_mapping_protected",
		"node_id":        nodeID,
		"local_username": localUsername,
		"admin_username": adminUsername,
	})
	return false
}

func (s *Server) ensurePowerUserCanOperateNodeWide(c *gin.Context, nodeID string, operation string) bool {
	if getAuthRole(c) != "power_user" {
		return true
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return false
	}
	adminLocals, err := s.store.ListNodeAdminMappedLocals(c.Request.Context(), nodeID, 20)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return false
	}
	if len(adminLocals) == 0 {
		return true
	}
	op := strings.TrimSpace(operation)
	if op == "" {
		op = "该操作"
	}
	c.JSON(http.StatusForbidden, gin.H{
		"error":             fmt.Sprintf("节点 %s 存在管理员映射账号（如 %s），高级用户不能执行%s", nodeID, adminLocals[0], op),
		"reason":            "admin_mapping_protected",
		"node_id":           nodeID,
		"admin_local_users": adminLocals,
	})
	return false
}

func (s *Server) resolveSSHListEntries(ctx context.Context, req sshListUpsertReq) ([]sshListEntry, error) {
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return nil, errors.New("node_id 不能为空")
	}
	manualUsers := trimUniq(req.Usernames)
	billingUsers := trimUniq(req.BillingUsernames)
	if len(manualUsers) == 0 && len(billingUsers) == 0 && len(req.PlatformAccounts) == 0 {
		return nil, errors.New("usernames/billing_usernames/platform_accounts 至少填写一项")
	}

	entries := map[string]sshListEntry{}
	addEntry := func(node, local string, sourceType string, sourcePlatformUsername string) {
		node = strings.TrimSpace(node)
		local = strings.TrimSpace(local)
		if node == "" || local == "" {
			return
		}
		if sourceType != "platform" {
			sourceType = "local"
			sourcePlatformUsername = ""
		}
		k := node + "|" + local
		if old, ok := entries[k]; ok {
			// 同一条目若同时命中“节点账号添加”和“平台账号添加”，优先记录为平台账号来源。
			if old.SourceType == "platform" {
				return
			}
		}
		entries[k] = sshListEntry{
			NodeID:                 node,
			LocalUsername:          local,
			SourceType:             sourceType,
			SourcePlatformUsername: strings.TrimSpace(sourcePlatformUsername),
		}
	}

	for _, local := range manualUsers {
		if nodeID == "*" {
			addEntry("*", local, "local", "")
		} else {
			addEntry(nodeID, local, "local", "")
		}
	}

	selectedByBilling := make(map[string][]sshListPlatformAccount)
	for _, it := range req.PlatformAccounts {
		billing := strings.TrimSpace(it.BillingUsername)
		accNode := strings.TrimSpace(it.NodeID)
		accLocal := strings.TrimSpace(it.LocalUsername)
		if billing == "" || accNode == "" || accLocal == "" {
			continue
		}
		if nodeID != "*" && accNode != nodeID {
			continue
		}
		selectedByBilling[billing] = append(selectedByBilling[billing], sshListPlatformAccount{
			BillingUsername: billing,
			NodeID:          accNode,
			LocalUsername:   accLocal,
		})
		addEntry(accNode, accLocal, "platform", billing)
	}

	for _, billing := range billingUsers {
		if selected, ok := selectedByBilling[billing]; ok && len(selected) > 0 {
			continue
		}
		accounts, err := s.store.ListUserNodeAccountsByBilling(ctx, billing, 5000)
		if err != nil {
			return nil, err
		}
		matched := 0
		for _, acc := range accounts {
			accNode := strings.TrimSpace(acc.NodeID)
			accLocal := strings.TrimSpace(acc.LocalUsername)
			if accNode == "" || accLocal == "" {
				continue
			}
			if nodeID != "*" && accNode != nodeID {
				continue
			}
			addEntry(accNode, accLocal, "platform", billing)
			matched++
		}
		if matched == 0 {
			if nodeID == "*" {
				addEntry("*", billing, "platform", billing)
			} else {
				addEntry(nodeID, billing, "platform", billing)
			}
		}
	}

	out := make([]sshListEntry, 0, len(entries))
	for _, v := range entries {
		out = append(out, v)
	}
	return out, nil
}

type sshUpsertResult struct {
	Applied               int      `json:"applied"`
	SkippedDueBlacklist   []string `json:"skipped_due_blacklist"`
	RemovedFromWhitelist  int      `json:"removed_from_whitelist"`
	RemovedFromExemptions int      `json:"removed_from_exemptions"`
	RemovedFromTemporary  int      `json:"removed_from_temporary_users"`
}

func (s *Server) upsertWhitelistEntries(ctx context.Context, entries []sshListEntry, createdBy string, reason string) (sshUpsertResult, error) {
	result := sshUpsertResult{}
	allowed := make([]sshListEntry, 0, len(entries))
	for _, e := range entries {
		blacklisted, err := s.store.IsBlacklisted(ctx, e.NodeID, e.LocalUsername)
		if err != nil {
			return result, err
		}
		if blacklisted {
			result.SkippedDueBlacklist = append(result.SkippedDueBlacklist, e.NodeID+":"+e.LocalUsername)
			continue
		}
		allowed = append(allowed, e)
	}
	grouped := map[string][]string{}
	for _, e := range allowed {
		grouped[e.NodeID] = append(grouped[e.NodeID], e.LocalUsername)
	}
	for nodeID, users := range grouped {
		if err := s.store.UpsertWhitelist(ctx, nodeID, trimUniq(users), createdBy, reason); err != nil {
			return result, err
		}
	}
	for _, e := range allowed {
		if err := s.store.UpsertSSHListSource(ctx, "whitelist", e.NodeID, e.LocalUsername, e.SourceType, e.SourcePlatformUsername, createdBy); err != nil {
			return result, err
		}
	}
	result.Applied = len(allowed)
	result.SkippedDueBlacklist = trimUniq(result.SkippedDueBlacklist)
	return result, nil
}

func (s *Server) upsertBlacklistEntries(ctx context.Context, entries []sshListEntry, createdBy string, reason string) (sshUpsertResult, error) {
	result := sshUpsertResult{}
	for _, e := range entries {
		if nodes, err := s.store.DeleteWhitelistWithNodes(ctx, e.NodeID, e.LocalUsername); err == nil {
			result.RemovedFromWhitelist += len(nodes)
		}
		_ = s.store.DeleteSSHListSource(ctx, "whitelist", e.NodeID, e.LocalUsername)
		if nodes, err := s.store.DeleteExemptionsWithNodes(ctx, e.NodeID, e.LocalUsername); err == nil {
			result.RemovedFromExemptions += len(nodes)
		}
		_ = s.store.DeleteSSHListSource(ctx, "exemptions", e.NodeID, e.LocalUsername)
		if nodes, err := s.store.DeleteTemporaryUsersWithNodes(ctx, e.NodeID, e.LocalUsername); err == nil {
			result.RemovedFromTemporary += len(nodes)
		}
		_ = s.store.DeleteSSHListSource(ctx, "temporary_users", e.NodeID, e.LocalUsername)
	}
	grouped := map[string][]string{}
	for _, e := range entries {
		grouped[e.NodeID] = append(grouped[e.NodeID], e.LocalUsername)
	}
	for nodeID, users := range grouped {
		if err := s.store.UpsertBlacklist(ctx, nodeID, trimUniq(users), createdBy, reason); err != nil {
			return result, err
		}
	}
	for _, e := range entries {
		if err := s.store.UpsertSSHListSource(ctx, "blacklist", e.NodeID, e.LocalUsername, e.SourceType, e.SourcePlatformUsername, createdBy); err != nil {
			return result, err
		}
	}
	result.Applied = len(entries)
	return result, nil
}

func (s *Server) upsertExemptionEntries(ctx context.Context, entries []sshListEntry, createdBy string, reason string) (sshUpsertResult, error) {
	result := sshUpsertResult{}
	allowed := make([]sshListEntry, 0, len(entries))
	for _, e := range entries {
		blacklisted, err := s.store.IsBlacklisted(ctx, e.NodeID, e.LocalUsername)
		if err != nil {
			return result, err
		}
		if blacklisted {
			result.SkippedDueBlacklist = append(result.SkippedDueBlacklist, e.NodeID+":"+e.LocalUsername)
			continue
		}
		allowed = append(allowed, e)
	}
	grouped := map[string][]string{}
	for _, e := range allowed {
		grouped[e.NodeID] = append(grouped[e.NodeID], e.LocalUsername)
	}
	for nodeID, users := range grouped {
		if err := s.store.UpsertExemptions(ctx, nodeID, trimUniq(users), createdBy, reason); err != nil {
			return result, err
		}
	}
	for _, e := range allowed {
		if err := s.store.UpsertSSHListSource(ctx, "exemptions", e.NodeID, e.LocalUsername, e.SourceType, e.SourcePlatformUsername, createdBy); err != nil {
			return result, err
		}
	}
	result.Applied = len(allowed)
	result.SkippedDueBlacklist = trimUniq(result.SkippedDueBlacklist)
	return result, nil
}

func (s *Server) upsertTemporaryUserEntries(ctx context.Context, entries []sshListEntry, createdBy string, reason string) (sshUpsertResult, error) {
	result := sshUpsertResult{}
	allowed := make([]sshListEntry, 0, len(entries))
	for _, e := range entries {
		blacklisted, err := s.store.IsBlacklisted(ctx, e.NodeID, e.LocalUsername)
		if err != nil {
			return result, err
		}
		if blacklisted {
			result.SkippedDueBlacklist = append(result.SkippedDueBlacklist, e.NodeID+":"+e.LocalUsername)
			continue
		}
		allowed = append(allowed, e)
	}
	grouped := map[string][]string{}
	for _, e := range allowed {
		grouped[e.NodeID] = append(grouped[e.NodeID], e.LocalUsername)
	}
	for nodeID, users := range grouped {
		if err := s.store.UpsertTemporaryUsers(ctx, nodeID, trimUniq(users), createdBy, reason); err != nil {
			return result, err
		}
	}
	for _, e := range allowed {
		if err := s.store.UpsertSSHListSource(ctx, "temporary_users", e.NodeID, e.LocalUsername, e.SourceType, e.SourcePlatformUsername, createdBy); err != nil {
			return result, err
		}
	}
	result.Applied = len(allowed)
	result.SkippedDueBlacklist = trimUniq(result.SkippedDueBlacklist)
	return result, nil
}

func (s *Server) enqueueExemptionClearActions(ctx context.Context, entries []sshListEntry, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "账号加入豁免名单"
	}
	for _, e := range entries {
		nodeID := strings.TrimSpace(e.NodeID)
		localUsername := strings.TrimSpace(e.LocalUsername)
		if nodeID == "" || localUsername == "" {
			continue
		}
		targetNodes := []string{nodeID}
		if nodeID == "*" {
			targetNodes = targetNodes[:0]
			nodes, err := s.store.ListNodes(ctx, 5000)
			if err != nil {
				log.Printf("[warn] 加入积分绕过名单后展开全部节点失败：local=%s err=%v", localUsername, err)
				continue
			}
			for _, node := range nodes {
				id := strings.TrimSpace(node.NodeID)
				if id != "" {
					targetNodes = append(targetNodes, id)
				}
			}
		}
		for _, targetNode := range trimUniq(targetNodes) {
			if action, ok := s.nextCPUQuotaAction(targetNode, localUsername, 0, reason+"，解除 CPU 限速", true); ok {
				s.enqueueNodeAction(targetNode, action)
			}
			if action, ok := s.nextMemoryLimitAction(targetNode, localUsername, 0, reason+"，解除内存限额", true); ok {
				s.enqueueNodeAction(targetNode, action)
			}
			if action, ok := s.nextGPUAccessAction(targetNode, localUsername, false, reason+"，解除欠费 GPU 限制", true); ok {
				s.enqueueNodeAction(targetNode, action)
			}
			if action, ok := s.nextGPUVisibilityAction(targetNode, localUsername, nil, false, reason+"，恢复 GPU 全可见", true); ok {
				s.enqueueNodeAction(targetNode, action)
			}
		}
	}
}

func affectedSSHListEntryNodes(entries []sshListEntry) []string {
	nodes := make([]string, 0, len(entries))
	for _, e := range entries {
		nodeID := strings.TrimSpace(e.NodeID)
		if nodeID != "" {
			nodes = append(nodes, nodeID)
		}
	}
	return trimUniq(nodes)
}

func filterSkippedSSHListEntries(entries []sshListEntry, skipped []string) []sshListEntry {
	if len(skipped) == 0 {
		return entries
	}
	skip := make(map[string]struct{}, len(skipped))
	for _, k := range skipped {
		k = strings.TrimSpace(k)
		if k != "" {
			skip[k] = struct{}{}
		}
	}
	out := make([]sshListEntry, 0, len(entries))
	for _, e := range entries {
		if _, ok := skip[e.NodeID+":"+e.LocalUsername]; ok {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) enqueueNodeRefreshActions(ctx context.Context, nodes []string, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "立即刷新 SSH/积分限速状态"
	}
	targets := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		nodeID := strings.TrimSpace(n)
		if nodeID == "" {
			continue
		}
		if nodeID == "*" {
			allNodes, err := s.store.ListNodes(ctx, 5000)
			if err != nil {
				log.Printf("[warn] 刷新全部节点失败：reason=%s err=%v", reason, err)
				continue
			}
			for _, node := range allNodes {
				id := strings.TrimSpace(node.NodeID)
				if id != "" {
					targets[id] = struct{}{}
				}
			}
			continue
		}
		targets[nodeID] = struct{}{}
	}
	for nodeID := range targets {
		s.enqueueNodeAction(nodeID, Action{
			Type:   "force_sync",
			Reason: reason,
		})
	}
}

func (s *Server) enqueueExemptionRefreshActions(ctx context.Context, nodes []string, localUsername string) {
	localUsername = strings.TrimSpace(localUsername)
	if localUsername == "" {
		return
	}
	reason := fmt.Sprintf("管理员删除豁免账号 %s，立即刷新 SSH/积分限速状态", localUsername)
	s.enqueueNodeRefreshActions(ctx, nodes, reason)
}

func (s *Server) fillSSHEntryDisplayMeta(ctx context.Context, nodeID string, listType string, whitelist []SSHWhitelistEntry, blacklist []SSHBlacklistEntry, exemptions []SSHExemptionEntry, temporaryUsers []SSHTemporaryUserEntry) error {
	sources, err := s.store.ListSSHListSources(ctx, listType, nodeID, 200000)
	if err != nil {
		return err
	}
	srcMap := make(map[string]SSHListSource, len(sources))
	for _, it := range sources {
		srcMap[it.NodeID+"|"+it.LocalUsername] = it
	}
	accounts, err := s.store.ListUserNodeAccounts(ctx, "", 200000)
	if err != nil {
		return err
	}
	accMap := make(map[string]string, len(accounts))
	localAnyMap := map[string]string{}
	for _, a := range accounts {
		key := strings.TrimSpace(a.NodeID) + "|" + strings.TrimSpace(a.LocalUsername)
		b := strings.TrimSpace(a.BillingUsername)
		if key != "|" && b != "" {
			accMap[key] = b
			localUser := strings.TrimSpace(a.LocalUsername)
			if _, ok := localAnyMap[localUser]; !ok {
				localAnyMap[localUser] = b
			}
		}
	}
	applyMeta := func(nodeID string, localUsername string, sourceType *string, sourcePlatformUsername *string, billingUsername *string) {
		k := strings.TrimSpace(nodeID) + "|" + strings.TrimSpace(localUsername)
		if src, ok := srcMap[k]; ok {
			*sourceType = strings.TrimSpace(src.SourceType)
			*sourcePlatformUsername = strings.TrimSpace(src.SourcePlatformUsername)
		}
		if strings.TrimSpace(*sourceType) != "platform" {
			*sourceType = "local"
			*sourcePlatformUsername = ""
		}
		if b, ok := accMap[k]; ok && b != "" {
			*billingUsername = b
		} else if strings.TrimSpace(nodeID) == "*" {
			if b, ok := localAnyMap[strings.TrimSpace(localUsername)]; ok && b != "" {
				*billingUsername = b
			}
		}
		if strings.TrimSpace(*billingUsername) == "" && strings.TrimSpace(*sourcePlatformUsername) != "" {
			*billingUsername = strings.TrimSpace(*sourcePlatformUsername)
		}
	}
	for i := range whitelist {
		applyMeta(whitelist[i].NodeID, whitelist[i].LocalUsername, &whitelist[i].SourceType, &whitelist[i].SourcePlatformUsername, &whitelist[i].BillingUsername)
	}
	for i := range blacklist {
		applyMeta(blacklist[i].NodeID, blacklist[i].LocalUsername, &blacklist[i].SourceType, &blacklist[i].SourcePlatformUsername, &blacklist[i].BillingUsername)
	}
	for i := range exemptions {
		applyMeta(exemptions[i].NodeID, exemptions[i].LocalUsername, &exemptions[i].SourceType, &exemptions[i].SourcePlatformUsername, &exemptions[i].BillingUsername)
	}
	for i := range temporaryUsers {
		applyMeta(temporaryUsers[i].NodeID, temporaryUsers[i].LocalUsername, &temporaryUsers[i].SourceType, &temporaryUsers[i].SourcePlatformUsername, &temporaryUsers[i].BillingUsername)
	}
	return nil
}

func (s *Server) enqueueKickSSHUser(ctx context.Context, nodeID string, localUsername string, reason string) {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	if nodeID == "" || localUsername == "" {
		return
	}
	targets := []string{}
	if nodeID == "*" {
		nodes, err := s.store.ListNodes(ctx, 5000)
		if err == nil {
			seen := map[string]struct{}{}
			for _, n := range nodes {
				id := strings.TrimSpace(n.NodeID)
				if id == "" {
					continue
				}
				if _, ok := seen[id]; ok {
					continue
				}
				seen[id] = struct{}{}
				targets = append(targets, id)
			}
		}
	} else {
		targets = append(targets, nodeID)
	}
	for _, id := range targets {
		exempted, err := s.store.IsExempted(ctx, id, localUsername)
		if err == nil && exempted {
			continue
		}
		s.enqueueNodeAction(id, Action{
			Type:     "kick_ssh_user",
			Username: localUsername,
			Reason:   reason,
		})
	}
}

func (s *Server) handleAdminWhitelistList(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	rows, err := s.store.ListWhitelist(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.fillSSHEntryDisplayMeta(c.Request.Context(), nodeID, "whitelist", rows, nil, nil, nil); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": rows})
}

func (s *Server) handleAdminWhitelistUpsert(c *gin.Context) {
	var req sshListUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entries, err := s.resolveSSHListEntries(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	result, err := s.upsertWhitelistEntries(c.Request.Context(), entries, s.currentOperator(c), strings.TrimSpace(req.Reason))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                    true,
		"entries":               len(entries),
		"applied":               result.Applied,
		"skipped_due_blacklist": result.SkippedDueBlacklist,
		"message":               "黑名单优先：与黑名单冲突的账号已自动跳过",
	})
}

func (s *Server) handleAdminWhitelistDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	nodes, err := s.store.DeleteWhitelistWithNodes(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	for _, n := range nodes {
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "whitelist", n, localUsername)
		s.enqueueKickSSHUser(c.Request.Context(), n, localUsername, fmt.Sprintf("管理员 %s 删除白名单，已强制断开该账号 SSH 会话", operator))
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "kicked": true})
}

func (s *Server) handleAdminBlacklistList(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	rows, err := s.store.ListBlacklist(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.fillSSHEntryDisplayMeta(c.Request.Context(), nodeID, "blacklist", nil, rows, nil, nil); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": rows})
}

func (s *Server) handleAdminBlacklistUpsert(c *gin.Context) {
	var req sshListUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entries, err := s.resolveSSHListEntries(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	result, err := s.upsertBlacklistEntries(c.Request.Context(), entries, operator, strings.TrimSpace(req.Reason))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, e := range entries {
		s.enqueueKickSSHUser(c.Request.Context(), e.NodeID, e.LocalUsername, fmt.Sprintf("管理员 %s 加入 SSH 黑名单，已强制断开该账号 SSH 会话", operator))
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                           true,
		"entries":                      len(entries),
		"applied":                      result.Applied,
		"kicked":                       true,
		"removed_from_whitelist":       result.RemovedFromWhitelist,
		"removed_from_exemptions":      result.RemovedFromExemptions,
		"removed_from_temporary_users": result.RemovedFromTemporary,
		"message":                      "黑名单优先：冲突项已从白名单/豁免名单/临时用户自动移除",
	})
}

func (s *Server) handleAdminBlacklistDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	nodes, err := s.store.DeleteBlacklistWithNodes(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, n := range nodes {
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "blacklist", n, localUsername)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminExemptionsList(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	rows, err := s.store.ListExemptions(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.fillSSHEntryDisplayMeta(c.Request.Context(), nodeID, "exemptions", nil, nil, rows, nil); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": rows})
}

func (s *Server) handleAdminExemptionsUpsert(c *gin.Context) {
	var req sshListUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entries, err := s.resolveSSHListEntries(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	result, err := s.upsertExemptionEntries(c.Request.Context(), entries, operator, strings.TrimSpace(req.Reason))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	appliedEntries := filterSkippedSSHListEntries(entries, result.SkippedDueBlacklist)
	s.enqueueExemptionClearActions(c.Request.Context(), appliedEntries, strings.TrimSpace(req.Reason))
	c.JSON(http.StatusOK, gin.H{
		"ok":                    true,
		"entries":               len(entries),
		"applied":               result.Applied,
		"skipped_due_blacklist": result.SkippedDueBlacklist,
		"message":               "黑名单优先：与黑名单冲突的账号已自动跳过",
	})
}

func (s *Server) handleAdminExemptionsDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	nodes, err := s.store.DeleteExemptionsWithNodes(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, n := range nodes {
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "exemptions", n, localUsername)
	}
	s.enqueueExemptionRefreshActions(c.Request.Context(), nodes, localUsername)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminTemporaryUsersList(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	rows, err := s.store.ListTemporaryUsers(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.fillSSHEntryDisplayMeta(c.Request.Context(), nodeID, "temporary_users", nil, nil, nil, rows); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": rows})
}

func (s *Server) handleAdminTemporaryUsersUpsert(c *gin.Context) {
	var req sshListUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entries, err := s.resolveSSHListEntries(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := s.currentOperator(c)
	result, err := s.upsertTemporaryUserEntries(c.Request.Context(), entries, operator, strings.TrimSpace(req.Reason))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	appliedEntries := filterSkippedSSHListEntries(entries, result.SkippedDueBlacklist)
	s.enqueueExemptionClearActions(c.Request.Context(), appliedEntries, strings.TrimSpace(req.Reason))
	s.enqueueNodeRefreshActions(c.Request.Context(), affectedSSHListEntryNodes(appliedEntries), "管理员添加临时用户，立即刷新 SSH/积分限速状态")
	c.JSON(http.StatusOK, gin.H{
		"ok":                    true,
		"entries":               len(entries),
		"applied":               result.Applied,
		"skipped_due_blacklist": result.SkippedDueBlacklist,
		"message":               "临时用户已放行 SSH，并跳过积分扣费/限速；黑名单仍优先。",
	})
}

func (s *Server) handleAdminTemporaryUsersDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	localUsername := strings.TrimSpace(c.Query("local_username"))
	nodes, err := s.store.DeleteTemporaryUsersWithNodes(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, n := range nodes {
		_ = s.store.DeleteSSHListSource(c.Request.Context(), "temporary_users", n, localUsername)
		s.enqueueKickSSHUser(c.Request.Context(), n, localUsername, "管理员删除临时用户，已强制刷新登录权限并断开现有 SSH 会话")
	}
	s.enqueueNodeRefreshActions(c.Request.Context(), nodes, fmt.Sprintf("管理员删除临时用户 %s，立即刷新 SSH/积分限速状态", localUsername))
	c.JSON(http.StatusOK, gin.H{"ok": true, "kicked": true})
}

type powerUserCreateReq struct {
	Username               string `json:"username"`
	Password               string `json:"password"`
	CanViewBoard           bool   `json:"can_view_board"`
	CanViewNodes           bool   `json:"can_view_nodes"`
	CanManageNodes         bool   `json:"can_manage_nodes"`
	CanManagePoints        bool   `json:"can_manage_points"`
	CanPointsUsers         bool   `json:"can_points_users"`
	CanPointsBatchFiltered bool   `json:"can_points_batch_filtered"`
	CanPointsBatchAll      bool   `json:"can_points_batch_all"`
	CanPointsRecords       bool   `json:"can_points_records"`
	CanPointsMonthly       bool   `json:"can_points_monthly"`
	CanPointsSpecialRules  bool   `json:"can_points_special_rules"`
	CanReviewRequests      bool   `json:"can_review_requests"`
	CanManagePlatformUsers bool   `json:"can_manage_platform_users"`
}

type powerUserPromoteReq struct {
	Username               string `json:"username"`
	CanViewBoard           bool   `json:"can_view_board"`
	CanViewNodes           bool   `json:"can_view_nodes"`
	CanManageNodes         bool   `json:"can_manage_nodes"`
	CanManagePoints        bool   `json:"can_manage_points"`
	CanPointsUsers         bool   `json:"can_points_users"`
	CanPointsBatchFiltered bool   `json:"can_points_batch_filtered"`
	CanPointsBatchAll      bool   `json:"can_points_batch_all"`
	CanPointsRecords       bool   `json:"can_points_records"`
	CanPointsMonthly       bool   `json:"can_points_monthly"`
	CanPointsSpecialRules  bool   `json:"can_points_special_rules"`
	CanReviewRequests      bool   `json:"can_review_requests"`
	CanManagePlatformUsers bool   `json:"can_manage_platform_users"`
}

type powerUserPermReq struct {
	CanViewBoard           bool `json:"can_view_board"`
	CanViewNodes           bool `json:"can_view_nodes"`
	CanManageNodes         bool `json:"can_manage_nodes"`
	CanManagePoints        bool `json:"can_manage_points"`
	CanPointsUsers         bool `json:"can_points_users"`
	CanPointsBatchFiltered bool `json:"can_points_batch_filtered"`
	CanPointsBatchAll      bool `json:"can_points_batch_all"`
	CanPointsRecords       bool `json:"can_points_records"`
	CanPointsMonthly       bool `json:"can_points_monthly"`
	CanPointsSpecialRules  bool `json:"can_points_special_rules"`
	CanReviewRequests      bool `json:"can_review_requests"`
	CanManagePlatformUsers bool `json:"can_manage_platform_users"`
}

func (s *Server) handleAdminPowerUsersList(c *gin.Context) {
	limit := parseLimit(c.Query("limit"), 1000, 5000)
	rows, err := s.store.ListPowerUsers(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": rows})
}

func (s *Server) handleAdminPowerUsersCreate(c *gin.Context) {
	var req powerUserCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	createdBy := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if createdBy == "" {
		createdBy = "admin"
	}
	if err := s.store.CreatePowerUser(
		c.Request.Context(),
		req.Username,
		req.Password,
		req.CanViewBoard,
		req.CanViewNodes,
		req.CanManageNodes,
		req.CanManagePoints,
		req.CanPointsUsers,
		req.CanPointsBatchFiltered,
		req.CanPointsBatchAll,
		req.CanPointsRecords,
		req.CanPointsMonthly,
		req.CanPointsSpecialRules,
		req.CanReviewRequests,
		req.CanManagePlatformUsers,
		createdBy,
	); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminPowerUsersPromote(c *gin.Context) {
	var req powerUserPromoteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	if err := s.store.PromotePlatformUserToPowerUser(
		c.Request.Context(),
		req.Username,
		req.CanViewBoard,
		req.CanViewNodes,
		req.CanManageNodes,
		req.CanManagePoints,
		req.CanPointsUsers,
		req.CanPointsBatchFiltered,
		req.CanPointsBatchAll,
		req.CanPointsRecords,
		req.CanPointsMonthly,
		req.CanPointsSpecialRules,
		req.CanReviewRequests,
		req.CanManagePlatformUsers,
		operator,
	); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminPowerUsersUpdatePermissions(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	var req powerUserPermReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updatedBy := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if updatedBy == "" {
		updatedBy = "admin"
	}
	if err := s.store.UpdatePowerUserPermissions(
		c.Request.Context(),
		username,
		req.CanViewBoard,
		req.CanViewNodes,
		req.CanManageNodes,
		req.CanManagePoints,
		req.CanPointsUsers,
		req.CanPointsBatchFiltered,
		req.CanPointsBatchAll,
		req.CanPointsRecords,
		req.CanPointsMonthly,
		req.CanPointsSpecialRules,
		req.CanReviewRequests,
		req.CanManagePlatformUsers,
		updatedBy,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminPowerUsersDelete(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if err := s.store.DeletePowerUser(c.Request.Context(), username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminPowerUsersDemote(c *gin.Context) {
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if err := s.store.DemotePowerUserToPlatformUser(c.Request.Context(), username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminPrices(c *gin.Context) {
	prices, err := s.store.ListPrices(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"prices": prices})
}

type setPriceReq struct {
	GPUModel       string  `json:"gpu_model"`
	PricePerMinute float64 `json:"price_per_minute"`
}

func (s *Server) handleAdminSetPrice(c *gin.Context) {
	var req setPriceReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.store.UpsertPrice(c.Request.Context(), req.GPUModel, req.PricePerMinute); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminUsage(c *gin.Context) {
	billingUsername := strings.TrimSpace(c.Query("billing_username"))
	if billingUsername == "" {
		// 兼容旧参数
		billingUsername = strings.TrimSpace(c.Query("username"))
	}
	localUsername := strings.TrimSpace(c.Query("local_username"))
	unregisteredOnly := strings.TrimSpace(c.Query("unregistered_only")) == "1"
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	from, hasFrom, to, hasTo, err := parseUsageRange(c.Query("from"), c.Query("to"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// 概览只需要按账号汇总的结果；原始采样按账号下钻时再单独拉取，
	// 避免为了一张看不到的列表扫描整个区间。
	records := make([]UsageRecord, 0)
	if strings.TrimSpace(c.Query("include_records")) != "0" {
		records, err = s.store.ListUsageAdmin(c.Request.Context(), billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to, limit)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	auditCases, err := s.store.ListProcessAuditCases(c.Request.Context(), billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	killRecords, err := s.store.ListProcessKillRecordsAdmin(c.Request.Context(), billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"records": records, "kill_records": killRecords, "audit_cases": auditCases})
}

func (s *Server) handleAdminStatsUsers(c *gin.Context) {
	from, to, err := parseStatsRange(c, 365)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": []UsageUserSummary{}})
		return
	}
	rows, err := s.store.ListUsageSummaryByUser(c.Request.Context(), from, to, limit, visibleNodes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": rows})
}

func (s *Server) handleAdminStatsPlatformUsers(c *gin.Context) {
	from, to, err := parseStatsRange(c, 365)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": []PlatformUsageUserSummary{}})
		return
	}
	rows, err := s.store.ListPlatformUsageSummaryByUser(c.Request.Context(), from, to, limit, visibleNodes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if getAuthRole(c) == "power_user" {
		adminSet, setErr := s.adminUsernameSet(c.Request.Context())
		if setErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": setErr.Error()})
			return
		}
		filtered := make([]PlatformUsageUserSummary, 0, len(rows))
		for _, r := range rows {
			if _, isAdmin := adminSet[strings.TrimSpace(r.PlatformUsername)]; isAdmin {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": rows})
}

func (s *Server) handleAdminStatsPlatformUserNodes(c *gin.Context) {
	from, to, err := parseStatsRange(c, 365)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	username := strings.TrimSpace(c.Param("username"))
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	if getAuthRole(c) == "power_user" {
		isAdmin, aErr := s.store.IsAdminAccount(c.Request.Context(), username)
		if aErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": aErr.Error()})
			return
		}
		if isAdmin {
			c.JSON(http.StatusNotFound, gin.H{"error": "平台账号不存在"})
			return
		}
	}
	limit := parseLimit(c.Query("limit"), 2000, 20000)
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "username": username, "rows": []PlatformUsageNodeDetail{}})
		return
	}
	rows, err := s.store.ListPlatformUsageNodeDetails(c.Request.Context(), username, from, to, limit, visibleNodes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "username": username, "rows": rows})
}

func (s *Server) handleAdminStatsDaily(c *gin.Context) {
	from, to, err := parseStatsRange(c, 30)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": []UsageDailyOverview{}})
		return
	}
	rows, err := s.store.ListUsageDailyOverview(c.Request.Context(), from, to, visibleNodes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": rows})
}

func (s *Server) handleAdminProfileChangeRequestsList(c *gin.Context) {
	status := strings.TrimSpace(c.Query("status"))
	username := strings.TrimSpace(c.Query("username"))
	limit := parseLimit(c.Query("limit"), 500, 5000)
	rows, err := s.store.ListProfileChangeRequestsAdmin(c.Request.Context(), status, username, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"requests": rows})
}

func (s *Server) handleAdminProfileChangeApprove(c *gin.Context) {
	s.handleAdminProfileChangeReview(c, "approved")
}

func (s *Server) handleAdminProfileChangeReject(c *gin.Context) {
	s.handleAdminProfileChangeReview(c, "rejected")
}

func (s *Server) handleAdminProfileChangeReview(c *gin.Context, newStatus string) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id 不合法"})
		return
	}
	reviewedBy := "admin"
	if v, ok := c.Get("auth_user"); ok {
		if s, ok2 := v.(string); ok2 && strings.TrimSpace(s) != "" {
			reviewedBy = strings.TrimSpace(s)
		}
	}
	var out ProfileChangeRequest
	if err := s.store.WithTx(c.Request.Context(), func(tx *sql.Tx) error {
		var err error
		out, err = s.store.ReviewProfileChangeRequestTx(c.Request.Context(), tx, id, newStatus, reviewedBy, time.Now())
		return err
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "request": out})
}

func (s *Server) handleAdminStatsMonthly(c *gin.Context) {
	from, to, err := parseStatsRange(c, 365)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 2000, 20000)
	offset := parseOffset(c.Query("offset"), 0, 1000000)
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": []UsageMonthlySummary{}, "has_more": false})
		return
	}
	rows, hasMore, err := s.store.ListUsageMonthlyByUser(c.Request.Context(), from, to, limit, offset, visibleNodes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if getAuthRole(c) == "power_user" {
		adminSet, setErr := s.adminUsernameSet(c.Request.Context())
		if setErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": setErr.Error()})
			return
		}
		filtered := make([]UsageMonthlySummary, 0, len(rows))
		for _, r := range rows {
			if _, isAdmin := adminSet[strings.TrimSpace(r.Username)]; isAdmin {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
		if len(rows) < limit {
			hasMore = false
		}
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": rows, "has_more": hasMore})
}

func (s *Server) handleAdminStatsRecharges(c *gin.Context) {
	from, to, err := parseStatsRange(c, 365)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	visibleNodes, restricted, err := s.visibleNodeIDsForPowerUser(c)
	if err != nil {
		if strings.TrimSpace(err.Error()) == "forbidden" {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if restricted && len(visibleNodes) == 0 {
		c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": []RechargeSummary{}})
		return
	}
	rows, err := s.store.ListRechargeSummary(c.Request.Context(), from, to, limit, visibleNodes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if getAuthRole(c) == "power_user" {
		adminSet, setErr := s.adminUsernameSet(c.Request.Context())
		if setErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": setErr.Error()})
			return
		}
		filtered := make([]RechargeSummary, 0, len(rows))
		for _, r := range rows {
			if _, isAdmin := adminSet[strings.TrimSpace(r.Username)]; isAdmin {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
	}
	c.JSON(http.StatusOK, gin.H{"from": formatRFC3339InBeijing(from), "to": formatRFC3339InBeijing(to), "rows": rows})
}

func (s *Server) handleAdminNodes(c *gin.Context) {
	limit := 200
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	nodes, err := s.store.ListNodes(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if getAuthRole(c) == "power_user" {
		username := strings.TrimSpace(c.GetString("auth_user"))
		visible, err := s.store.ListVisibleNodeIDsForPowerUser(c.Request.Context(), username)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		visibleSet := make(map[string]struct{}, len(visible))
		for _, id := range visible {
			visibleSet[id] = struct{}{}
		}
		filtered := make([]NodeStatus, 0, len(nodes))
		for _, n := range nodes {
			if _, ok := visibleSet[strings.TrimSpace(n.NodeID)]; ok {
				filtered = append(filtered, n)
			}
		}
		nodes = filtered
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
}

func (s *Server) handleAdminNodeDetail(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	minutes := 180
	if v := strings.TrimSpace(c.Query("minutes")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			minutes = n
		}
	}
	if minutes <= 0 {
		minutes = 180
	}
	if minutes > 24*7*60 {
		minutes = 24 * 7 * 60
	}
	limit := parseLimit(c.Query("limit"), 360, 5000)

	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 统一使用北京时间，避免跨时区部署造成时间窗口和页面展示不一致。
	to := nowInBeijing()
	from := to.Add(-time.Duration(minutes) * time.Minute)
	history, err := s.store.ListNodeRuntimeSnapshots(c.Request.Context(), nodeID, from, to, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	latest := NodeRuntimeSnapshot{}
	if len(history) > 0 {
		latest = history[0]
	} else {
		// 兼容：节点状态已更新但快照尚未入库时，至少返回 SSH 在线人数，避免前端显示 0。
		latest.NodeID = node.NodeID
		latest.ReportTS = node.LastReportTS
		latest.SSHUserCount = node.SSHActiveCount
		latest.GPUProcessCount = node.GPUProcessCount
		latest.CPUProcessCount = node.CPUProcessCount
		latest.CostTotal = node.CostTotal
	}
	// 返回升序，便于前端直接画时间序列图
	for i, j := 0, len(history)-1; i < j; i, j = i+1, j-1 {
		history[i], history[j] = history[j], history[i]
	}
	localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 3000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	localUsers, err = s.mergeMappedAccountsIntoNodeLocalUsers(c.Request.Context(), nodeID, localUsers)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	nowLocal := time.Now()
	monthStart := time.Date(nowLocal.Year(), nowLocal.Month(), 1, 0, 0, 0, 0, nowLocal.Location())
	monthlyUserCosts, err := s.store.ListNodeMonthlyUserCosts(c.Request.Context(), nodeID, monthStart, nowLocal, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	securityEvents, err := s.store.ListNodeSecurityEvents(c.Request.Context(), nodeID, "", nil, nil, 200)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	suspiciousUsers, err := s.store.ListNodeSuspiciousUsers(c.Request.Context(), nodeID, 7, 200)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"node":               node,
		"latest":             latest,
		"history":            history,
		"local_users":        localUsers,
		"monthly_user_costs": monthlyUserCosts,
		"monthly_from":       formatRFC3339InBeijing(monthStart),
		"monthly_to":         formatRFC3339InBeijing(nowLocal),
		"security_events":    securityEvents,
		"suspicious_users":   suspiciousUsers,
		"from":               formatRFC3339InBeijing(from),
		"to":                 formatRFC3339InBeijing(to),
	})
}

func (s *Server) resolveNodePointsInterceptPolicyValues(p NodePointsInterceptPolicy) (float64, float64, float64, float64) {
	threshold := s.cfg.LimitedThreshold
	limited := s.cfg.CPULimitPercentLimited
	blocked := s.cfg.CPULimitPercentBlocked
	overdraftMemory := s.cfg.OverdraftMemoryLimitGB
	if p.ThrottleThresholdPoints != nil {
		threshold = *p.ThrottleThresholdPoints
	}
	if p.LimitedCPUQuotaPercent != nil {
		limited = *p.LimitedCPUQuotaPercent
	}
	if p.BlockedCPUQuotaPercent != nil {
		blocked = *p.BlockedCPUQuotaPercent
	}
	if p.OverdraftMemoryLimitGB != nil {
		overdraftMemory = *p.OverdraftMemoryLimitGB
	}
	if overdraftMemory < 0 {
		overdraftMemory = 0
	}
	return threshold, limited, blocked, overdraftMemory
}

const (
	defaultNodeDiskQuotaSoftGB = 20
	defaultNodeDiskQuotaHardGB = 22
)

func normalizeNodeQuotaMounts(mounts []string) []string {
	cleaned := uniqTrim(mounts)
	out := make([]string, 0, len(cleaned))
	for _, m := range cleaned {
		x := strings.TrimSpace(m)
		if x == "" {
			continue
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		score := func(v string) int {
			switch strings.TrimSpace(v) {
			case "/home":
				return 0
			case "/":
				return 1
			default:
				return 2
			}
		}
		si := score(out[i])
		sj := score(out[j])
		if si != sj {
			return si < sj
		}
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func pickPreferredQuotaMount(mounts []string) string {
	out := normalizeNodeQuotaMounts(mounts)
	if len(out) == 0 {
		return ""
	}
	return out[0]
}

func containsQuotaMount(mounts []string, mount string) bool {
	mount = strings.TrimSpace(mount)
	if mount == "" {
		return false
	}
	for _, x := range mounts {
		if strings.TrimSpace(x) == mount {
			return true
		}
	}
	return false
}

func resolveDiskQuotaPolicyValues(p NodeDiskQuotaPolicy) (string, float64, float64) {
	mountpoint := strings.TrimSpace(p.Mountpoint)
	soft := float64(defaultNodeDiskQuotaSoftGB * 1024)
	hard := float64(defaultNodeDiskQuotaHardGB * 1024)
	if p.DefaultSoft != nil {
		soft = *p.DefaultSoft
	}
	if p.DefaultHard != nil {
		hard = *p.DefaultHard
	}
	return mountpoint, soft, hard
}

func (s *Server) enqueueDefaultNodeDiskQuotaForMapping(
	ctx context.Context,
	nodeID string,
	localUsername string,
	billingUsername string,
	operator string,
	reason string,
	delaySeconds int,
) error {
	nodeID = strings.TrimSpace(nodeID)
	localUsername = strings.TrimSpace(localUsername)
	billingUsername = strings.TrimSpace(billingUsername)
	operator = strings.TrimSpace(operator)
	reason = strings.TrimSpace(reason)
	if nodeID == "" || localUsername == "" || billingUsername == "" {
		return nil
	}
	isPrivileged, err := s.store.IsPrivilegedAccount(ctx, billingUsername)
	if err != nil {
		return err
	}
	if isPrivileged {
		return nil
	}
	policy, err := s.store.GetNodeDiskQuotaPolicy(ctx, nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if !policy.Enabled {
		return nil
	}
	node, err := s.store.GetNodeStatus(ctx, nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	mountpoint, softMB, hardMB := resolveDiskQuotaPolicyValues(policy)
	if mountpoint == "" {
		mountpoint = pickPreferredQuotaMount(node.DiskQuotaMounts)
	}
	if mountpoint == "" || (softMB <= 0 && hardMB <= 0) {
		return nil
	}
	if operator == "" {
		operator = "admin"
	}
	if reason == "" {
		reason = fmt.Sprintf("平台账号 %s 映射生效后自动应用节点默认磁盘配额", billingUsername)
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:                "set_disk_quota",
		Username:            localUsername,
		DiskQuotaMountpoint: mountpoint,
		DiskQuotaSoftMB:     softMB,
		DiskQuotaHardMB:     hardMB,
		DelaySeconds:        delaySeconds,
		Reason:              reason,
	})
	return nil
}

func (s *Server) parseSecurityEventRange(c *gin.Context) (*time.Time, *time.Time, error) {
	var fromPtr *time.Time
	var toPtr *time.Time
	if x := strings.TrimSpace(c.Query("from")); x != "" {
		t, err := parseTimeFlexible(x)
		if err != nil {
			return nil, nil, fmt.Errorf("from 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		fromPtr = &t
	}
	if x := strings.TrimSpace(c.Query("to")); x != "" {
		t, err := parseTimeFlexible(x)
		if err != nil {
			return nil, nil, fmt.Errorf("to 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		if len(x) == len("2006-01-02") {
			t = endOfDateForPostgres(t)
		}
		toPtr = &t
	}
	if fromPtr != nil && toPtr != nil && toPtr.Before(*fromPtr) {
		return nil, nil, fmt.Errorf("to 不能早于 from")
	}
	return fromPtr, toPtr, nil
}

func (s *Server) handleAdminNodeSecurityEvents(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	eventType := strings.TrimSpace(c.Query("event_type"))
	limit := parseLimit(c.Query("limit"), 200, 2000)
	summaryLimit := parseLimit(c.Query("summary_limit"), 120, 1000)
	from, to, err := s.parseSecurityEventRange(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	events, err := s.store.ListNodeSecurityEvents(c.Request.Context(), nodeID, eventType, from, to, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	summaries, err := s.store.ListNodeSecurityEventSummaries(c.Request.Context(), nodeID, eventType, from, to, summaryLimit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	suspiciousDays := 7
	rangeFrom := time.Now().Add(-7 * 24 * time.Hour)
	rangeTo := time.Now()
	if from != nil || to != nil {
		if from != nil {
			rangeFrom = *from
		}
		if to != nil {
			rangeTo = *to
		}
		if rangeTo.Before(rangeFrom) {
			rangeTo = rangeFrom
		}
		days := int(rangeTo.Sub(rangeFrom).Hours()/24.0) + 1
		if days < 1 {
			days = 1
		}
		if days > 365 {
			days = 365
		}
		suspiciousDays = days
	}
	var users []NodeSuspiciousUser
	if from != nil || to != nil {
		users, err = s.store.ListNodeSuspiciousUsersByRange(c.Request.Context(), nodeID, rangeFrom, rangeTo, 500)
	} else {
		users, err = s.store.ListNodeSuspiciousUsers(c.Request.Context(), nodeID, suspiciousDays, 500)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var fromText string
	var toText string
	if from != nil {
		fromText = formatRFC3339InBeijing(*from)
	}
	if to != nil {
		toText = formatRFC3339InBeijing(*to)
	}
	c.JSON(http.StatusOK, gin.H{
		"node_id":            nodeID,
		"event_type":         eventType,
		"events":             events,
		"event_summaries":    summaries,
		"suspicious_users":   users,
		"suspicious_days":    suspiciousDays,
		"from":               fromText,
		"to":                 toText,
		"summary_normalizer": "event_type + severity + reason(数字归一化)",
	})
}

type adminNodeSSHGuardSetReq struct {
	Enabled bool `json:"enabled"`
	// KickSSHAll 未缺省（nil）时保持历史行为：开启拦截即清空该节点全部 SSH 会话。
	// 显式传 false 可只开启拦截、不动当前在线会话（新登录立即按新规则判定）。
	KickSSHAll *bool `json:"kick_ssh_all"`
}

type adminNodePointsInterceptSetReq struct {
	Enabled                 bool     `json:"enabled"`
	ThrottleThresholdPoints *float64 `json:"throttle_threshold_points"`
	LimitedCPUQuotaPercent  *float64 `json:"limited_cpu_quota_percent"`
	BlockedCPUQuotaPercent  *float64 `json:"blocked_cpu_quota_percent"`
	OverdraftMemoryLimitGB  *float64 `json:"overdraft_memory_limit_gb"`
}

type adminNodeDiskQuotaSetReq struct {
	Enabled       bool     `json:"enabled"`
	Mountpoint    string   `json:"mountpoint"`
	DefaultSoftMB *float64 `json:"default_soft_mb"`
	DefaultHardMB *float64 `json:"default_hard_mb"`
	ApplyToAll    bool     `json:"apply_to_all"`
}

type adminNodeDiskQuotaApplyUserReq struct {
	LocalUsername string  `json:"local_username"`
	SoftMB        float64 `json:"soft_mb"`
	HardMB        float64 `json:"hard_mb"`
}

type adminNodeDiskQuotaApplyReq struct {
	Mountpoint string                           `json:"mountpoint"`
	AllUsers   bool                             `json:"all_users"`
	SoftMB     *float64                         `json:"soft_mb"`
	HardMB     *float64                         `json:"hard_mb"`
	Users      []adminNodeDiskQuotaApplyUserReq `json:"users"`
}

type adminNodeModelPriceOverride struct {
	GPUModel       string  `json:"gpu_model"`
	PricePerMinute float64 `json:"price_per_minute"`
}

type adminNodePriceSetReq struct {
	PricePerMinute        *float64                      `json:"price_per_minute"`
	CPUPricePerCoreMinute *float64                      `json:"cpu_price_per_core_minute"`
	UseDefault            bool                          `json:"use_default"`
	ModelPriceOverrides   []adminNodeModelPriceOverride `json:"model_price_overrides"`
}

func nodeModelPriceOverridesToRespRows(in map[string]float64) []gin.H {
	if len(in) == 0 {
		return []gin.H{}
	}
	keys := make([]string, 0, len(in))
	for model := range in {
		keys = append(keys, model)
	}
	sort.Strings(keys)
	out := make([]gin.H, 0, len(keys))
	for _, model := range keys {
		out = append(out, gin.H{
			"gpu_model":        model,
			"price_per_minute": in[model],
		})
	}
	return out
}

func (s *Server) defaultCPUPricePerCoreMinuteWithSource(ctx context.Context) (float64, string) {
	cpuPrice := s.cfg.CPUPricePerCoreMinute
	prices, err := s.store.ListPrices(ctx)
	if err != nil {
		return cpuPrice, "config_default_cpu_price"
	}
	priceIndex := NewPriceIndex(prices)
	if v, ok := priceIndex.MatchPrice("CPU_CORE"); ok {
		cpuPrice = v
		return cpuPrice, "resource_prices_cpu_core"
	}
	return cpuPrice, "config_default_cpu_price"
}

func (s *Server) defaultCPUPricePerCoreMinute(ctx context.Context) float64 {
	v, _ := s.defaultCPUPricePerCoreMinuteWithSource(ctx)
	return v
}

// shouldKickSSHAllOnGuardEnable 判断本次开启拦截是否需要清空该节点现有 SSH 会话。
// 关闭拦截、重复开启、或调用方显式要求不清会话时不发 kick_ssh_all。
func shouldKickSSHAllOnGuardEnable(prevEnabled, enabled bool, kickSSHAll *bool) bool {
	if !enabled || prevEnabled {
		return false
	}
	if kickSSHAll == nil {
		return true
	}
	return *kickSSHAll
}

func (s *Server) handleAdminNodeSSHGuardSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	var req adminNodeSSHGuardSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	prevEnabled, err := s.store.IsNodeSSHGuardEnabled(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if err := s.store.UpsertNodeSSHGuardPolicy(c.Request.Context(), nodeID, req.Enabled, operator); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	kickTriggered := shouldKickSSHAllOnGuardEnable(prevEnabled, req.Enabled, req.KickSSHAll)
	if kickTriggered {
		s.enqueueNodeAction(nodeID, Action{
			Type:   "kick_ssh_all",
			Reason: fmt.Sprintf("管理员 %s 开启了未注册用户拦截，要求全部 SSH 会话重新登录", operator),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"enabled":        req.Enabled,
		"previous":       prevEnabled,
		"kick_triggered": kickTriggered,
	})
}

func (s *Server) handleAdminNodePointsInterceptGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	policy, err := s.store.GetNodePointsInterceptPolicy(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	threshold, limitedQuota, blockedQuota, overdraftMemoryLimit := s.resolveNodePointsInterceptPolicyValues(policy)
	c.JSON(http.StatusOK, gin.H{
		"ok":                            true,
		"node_id":                       nodeID,
		"enabled":                       policy.Enabled,
		"throttle_threshold_points":     policy.ThrottleThresholdPoints,
		"limited_cpu_quota_percent":     policy.LimitedCPUQuotaPercent,
		"blocked_cpu_quota_percent":     policy.BlockedCPUQuotaPercent,
		"overdraft_memory_limit_gb":     policy.OverdraftMemoryLimitGB,
		"effective_threshold_points":    threshold,
		"effective_limited_cpu_quota":   limitedQuota,
		"effective_blocked_cpu_quota":   blockedQuota,
		"effective_overdraft_memory_gb": overdraftMemoryLimit,
		"default_threshold_points":      s.cfg.LimitedThreshold,
		"default_limited_cpu_quota":     s.cfg.CPULimitPercentLimited,
		"default_blocked_cpu_quota":     s.cfg.CPULimitPercentBlocked,
		"default_overdraft_memory_gb":   s.cfg.OverdraftMemoryLimitGB,
		"cpu_control_enabled_on_server": s.cfg.EnableCPUControl,
	})
}

func (s *Server) handleAdminNodePointsInterceptSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodePointsInterceptSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	prevPolicy, err := s.store.GetNodePointsInterceptPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if err := s.store.UpsertNodePointsInterceptPolicy(
		c.Request.Context(),
		nodeID,
		req.Enabled,
		req.ThrottleThresholdPoints,
		req.LimitedCPUQuotaPercent,
		req.BlockedCPUQuotaPercent,
		req.OverdraftMemoryLimitGB,
		operator,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	updatedPolicy, err := s.store.GetNodePointsInterceptPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	threshold, limitedQuota, blockedQuota, overdraftMemoryLimit := s.resolveNodePointsInterceptPolicyValues(updatedPolicy)
	quotaResetTargets := 0
	quotaSyncTargets := 0
	memorySyncTargets := 0
	gpuResetTargets := 0
	monthlyCfg, err := s.store.GetMonthlyPointsConfig(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// 策略变更后立即重算并下发 CPU 配额，避免必须等待下一次采集上报才生效。
	if localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 5000); err == nil {
		nodeManualGPUVisibility := make(map[string]NodeUserGPUVisibility)
		if limits, err := s.store.ListNodeUserGPUVisibility(c.Request.Context(), nodeID, "", 10000); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		} else {
			for _, l := range limits {
				local := strings.TrimSpace(l.LocalUsername)
				if local == "" {
					continue
				}
				nodeManualGPUVisibility[local] = l
			}
		}
		seen := map[string]struct{}{}
		for _, u := range localUsers {
			local := strings.TrimSpace(u.LocalUsername)
			if local == "" {
				continue
			}
			if _, ok := seen[local]; ok {
				continue
			}
			seen[local] = struct{}{}

			targetQuota := 0.0
			targetMemoryGB := 0.0
			reason := fmt.Sprintf("管理员 %s 更新节点积分限速策略，解除 CPU 限制", operator)
			memoryReason := fmt.Sprintf("管理员 %s 更新节点积分限速策略，解除内存限额", operator)
			if req.Enabled {
				billing := strings.TrimSpace(u.PlatformUsername)
				if billing == "" {
					continue
				}
				pu, err := s.store.GetUser(c.Request.Context(), billing)
				if err != nil {
					continue
				}
				exclusiveByNode, err := s.store.NodeExclusiveBalancesByNode(c.Request.Context(), billing)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
					return
				}
				effectiveBalance := round4(pu.UsableBalance() + exclusiveByNode[nodeID])
				overdraftExceeded := isOverdraftExceeded(effectiveBalance, monthlyCfg.MaxOverdraftLimit)
				switch {
				case overdraftExceeded:
					targetQuota = blockedQuota
					reason = fmt.Sprintf("管理员 %s 更新节点积分限速策略：余额 %.2f 已超过每月欠费上限 %.2f，执行欠费强限速（%.2f%%）", operator, effectiveBalance, normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit), blockedQuota)
				case effectiveBalance <= threshold:
					targetQuota = limitedQuota
					reason = fmt.Sprintf("管理员 %s 更新节点积分限速策略：余额 %.2f<=阈值 %.2f，执行低积分限速（%.2f%%）", operator, effectiveBalance, threshold, limitedQuota)
				default:
					targetQuota = 0
				}
				if overdraftExceeded && overdraftMemoryLimit > 0 {
					targetMemoryGB = overdraftMemoryLimit
					memoryReason = fmt.Sprintf("管理员 %s 更新节点积分限速策略：余额 %.2f 已超过每月欠费上限，内存上限设为 %.2f GB", operator, effectiveBalance, targetMemoryGB)
				} else {
					memoryReason = fmt.Sprintf("管理员 %s 更新节点积分限速策略：余额 %.2f 未超过每月欠费上限，解除内存限额", operator, effectiveBalance)
				}
			} else {
				reason = fmt.Sprintf("管理员 %s 关闭积分拦截，按节点策略解除 CPU 限速", operator)
				memoryReason = fmt.Sprintf("管理员 %s 关闭积分拦截，按节点策略解除内存限额", operator)
			}

			targetQuota, reason, manualErr := s.applyManualCPUQuotaOverride(c.Request.Context(), nodeID, local, targetQuota, reason)
			if manualErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": manualErr.Error()})
				return
			}
			targetMemoryGB, memoryReason, manualMemoryErr := s.applyManualMemoryLimitOverride(c.Request.Context(), nodeID, local, targetMemoryGB, memoryReason)
			if manualMemoryErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": manualMemoryErr.Error()})
				return
			}
			if s.enqueueCPUQuotaAction(nodeID, local, targetQuota, reason, true) {
				quotaSyncTargets++
				if !req.Enabled {
					quotaResetTargets++
				}
			}
			if action, ok := s.nextMemoryLimitAction(nodeID, local, targetMemoryGB, memoryReason, true); ok {
				s.enqueueNodeAction(nodeID, action)
				memorySyncTargets++
			}
			if !req.Enabled {
				gpuResetQueued := false
				if action, ok := s.nextGPUAccessAction(nodeID, local, false, fmt.Sprintf("管理员 %s 关闭积分拦截，恢复 GPU 可见性", operator), true); ok {
					s.enqueueNodeAction(nodeID, action)
					gpuResetQueued = true
				}
				if manualGPU, hasManualGPU := nodeManualGPUVisibility[local]; hasManualGPU && hasManualGPUVisibilityPolicy(manualGPU) {
					if action, ok := s.nextGPUVisibilityAction(nodeID, local, manualGPU.GPUIndices, manualGPU.DenyAll, manualGPUVisibilityReason(manualGPU), true); ok {
						s.enqueueNodeAction(nodeID, action)
						gpuResetQueued = true
					}
				} else {
					if action, ok := s.nextGPUVisibilityAction(nodeID, local, nil, false, fmt.Sprintf("管理员 %s 关闭积分拦截，恢复 GPU 全可见", operator), true); ok {
						s.enqueueNodeAction(nodeID, action)
						gpuResetQueued = true
					}
				}
				if gpuResetQueued {
					gpuResetTargets++
				}
			}
		}
	}
	// 语义：关闭积分拦截开关 => 不扣分且不限速，需要主动清理本节点历史 CPU 限速残留。
	if !req.Enabled {
		s.clearNodeCPUQuotaState(nodeID)
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 更新积分拦截策略，立即刷新节点策略", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":                            true,
		"node_id":                       nodeID,
		"enabled":                       updatedPolicy.Enabled,
		"previous":                      prevPolicy.Enabled,
		"quota_reset_targets":           quotaResetTargets,
		"quota_sync_targets":            quotaSyncTargets,
		"throttle_threshold_points":     updatedPolicy.ThrottleThresholdPoints,
		"limited_cpu_quota_percent":     updatedPolicy.LimitedCPUQuotaPercent,
		"blocked_cpu_quota_percent":     updatedPolicy.BlockedCPUQuotaPercent,
		"overdraft_memory_limit_gb":     updatedPolicy.OverdraftMemoryLimitGB,
		"effective_threshold_points":    threshold,
		"effective_limited_cpu_quota":   limitedQuota,
		"effective_blocked_cpu_quota":   blockedQuota,
		"effective_overdraft_memory_gb": overdraftMemoryLimit,
		"memory_sync_targets":           memorySyncTargets,
		"gpu_reset_targets":             gpuResetTargets,
	})
}

func (s *Server) handleAdminNodeDiskQuotaGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	policy, err := s.store.GetNodeDiskQuotaPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	mounts := normalizeNodeQuotaMounts(node.DiskQuotaMounts)
	preferredMount := pickPreferredQuotaMount(mounts)
	policyMount, defaultSoft, defaultHard := resolveDiskQuotaPolicyValues(policy)
	effectiveMount := policyMount
	if effectiveMount == "" {
		effectiveMount = preferredMount
	}
	localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	localUsers, err = s.mergeMappedAccountsIntoNodeLocalUsers(c.Request.Context(), nodeID, localUsers)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	userQuotas, err := s.store.ListNodeUserDiskQuotas(c.Request.Context(), nodeID, effectiveMount, 10000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	quotaMap := make(map[string]NodeUserDiskQuota, len(userQuotas))
	for _, q := range userQuotas {
		local := strings.TrimSpace(q.LocalUsername)
		if local == "" {
			continue
		}
		quotaMap[local] = q
	}
	for i := range localUsers {
		local := strings.TrimSpace(localUsers[i].LocalUsername)
		if local == "" {
			continue
		}
		if q, ok := quotaMap[local]; ok {
			localUsers[i].QuotaMountpoint = q.Mountpoint
			vUsed := q.UsedMB
			vSoft := q.SoftMB
			vHard := q.HardMB
			localUsers[i].QuotaUsedMB = &vUsed
			localUsers[i].QuotaSoftMB = &vSoft
			localUsers[i].QuotaHardMB = &vHard
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                   true,
		"node_id":              nodeID,
		"quota_installed":      node.DiskQuotaInstalled,
		"quota_mounts":         mounts,
		"preferred_mountpoint": preferredMount,
		"effective_mountpoint": effectiveMount,
		"enabled":              policy.Enabled,
		"mountpoint":           policy.Mountpoint,
		"default_soft_mb":      policy.DefaultSoft,
		"default_hard_mb":      policy.DefaultHard,
		"effective_soft_mb":    defaultSoft,
		"effective_hard_mb":    defaultHard,
		"users":                localUsers,
		"checked_at":           formatRFC3339InBeijing(node.LastReportTS),
	})
}

func (s *Server) handleAdminNodeDiskQuotaSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeDiskQuotaSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	mounts := normalizeNodeQuotaMounts(node.DiskQuotaMounts)
	if x := strings.TrimSpace(req.Mountpoint); x != "" && len(mounts) > 0 && !containsQuotaMount(mounts, x) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":        fmt.Sprintf("节点未检测到分区 %s 的 quota，已检测分区：%s", x, strings.Join(mounts, ", ")),
			"quota_mounts": mounts,
		})
		return
	}
	prevPolicy, err := s.store.GetNodeDiskQuotaPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// 预估“更新后策略”，用于 apply_to_all 的参数校验。
	nextMount := strings.TrimSpace(req.Mountpoint)
	if nextMount == "" {
		nextMount = strings.TrimSpace(prevPolicy.Mountpoint)
	}
	if nextMount == "" {
		nextMount = pickPreferredQuotaMount(mounts)
	}
	var nextSoft *float64
	var nextHard *float64
	if req.DefaultSoftMB != nil {
		v := *req.DefaultSoftMB
		nextSoft = &v
	} else if prevPolicy.DefaultSoft != nil {
		v := *prevPolicy.DefaultSoft
		nextSoft = &v
	}
	if req.DefaultHardMB != nil {
		v := *req.DefaultHardMB
		nextHard = &v
	} else if prevPolicy.DefaultHard != nil {
		v := *prevPolicy.DefaultHard
		nextHard = &v
	}
	_, _, _, normErr := normalizeDiskQuotaPolicyInput(nextMount, nextSoft, nextHard)
	if normErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": normErr.Error()})
		return
	}
	if req.ApplyToAll && req.Enabled {
		if nextMount == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "未检测到可用 quota 分区，请先在节点开启 quota 并等待上报"})
			return
		}
	}

	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if err := s.store.UpsertNodeDiskQuotaPolicy(
		c.Request.Context(),
		nodeID,
		req.Enabled,
		req.Mountpoint,
		req.DefaultSoftMB,
		req.DefaultHardMB,
		operator,
	); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updatedPolicy, err := s.store.GetNodeDiskQuotaPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	effectiveMount, effectiveSoft, effectiveHard := resolveDiskQuotaPolicyValues(updatedPolicy)
	if effectiveMount == "" {
		effectiveMount = pickPreferredQuotaMount(mounts)
	}
	appliedUsers := 0
	skippedAdminMappings := 0
	if req.ApplyToAll && updatedPolicy.Enabled && effectiveMount != "" {
		if localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 5000); err == nil {
			seen := map[string]struct{}{}
			adminCache := map[string]bool{}
			for _, u := range localUsers {
				local := strings.TrimSpace(u.LocalUsername)
				if local == "" {
					continue
				}
				if _, ok := seen[local]; ok {
					continue
				}
				seen[local] = struct{}{}
				adminMapped, checkErr := s.shouldSkipAdminMappedDiskQuotaTarget(c.Request.Context(), nodeID, u, adminCache)
				if checkErr == nil && adminMapped {
					skippedAdminMappings++
					continue
				}
				if checkErr != nil {
					log.Printf("skip disk quota target check failed node=%s local=%s err=%v", nodeID, local, checkErr)
				}
				s.enqueueNodeAction(nodeID, Action{
					Type:                "set_disk_quota",
					Username:            local,
					DiskQuotaMountpoint: effectiveMount,
					DiskQuotaSoftMB:     effectiveSoft,
					DiskQuotaHardMB:     effectiveHard,
					Reason:              fmt.Sprintf("管理员 %s 更新节点磁盘配额策略（全体应用）", operator),
				})
				appliedUsers++
			}
		}
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 更新节点磁盘配额策略，立即同步节点状态", operator),
	})
	warning := ""
	if !node.DiskQuotaInstalled {
		warning = "节点尚未检测到 quota 工具，策略可保存但下发动作可能失败"
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                   true,
		"node_id":              nodeID,
		"enabled":              updatedPolicy.Enabled,
		"mountpoint":           updatedPolicy.Mountpoint,
		"default_soft_mb":      updatedPolicy.DefaultSoft,
		"default_hard_mb":      updatedPolicy.DefaultHard,
		"effective_mountpoint": effectiveMount,
		"effective_soft_mb":    effectiveSoft,
		"effective_hard_mb":    effectiveHard,
		"quota_installed":      node.DiskQuotaInstalled,
		"quota_mounts":         mounts,
		"applied_users":        appliedUsers,
		"skipped_admin_users":  skippedAdminMappings,
		"warning":              warning,
	})
}

func (s *Server) handleAdminNodeDiskQuotaApply(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeDiskQuotaApplyReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	policy, err := s.store.GetNodeDiskQuotaPolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	mounts := normalizeNodeQuotaMounts(node.DiskQuotaMounts)
	mountpoint := strings.TrimSpace(req.Mountpoint)
	if mountpoint == "" {
		mountpoint = strings.TrimSpace(policy.Mountpoint)
	}
	if mountpoint == "" {
		mountpoint = pickPreferredQuotaMount(mounts)
	}
	if mountpoint == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未检测到可用 quota 分区，请先在节点开启 quota 并等待上报"})
		return
	}
	if len(mounts) > 0 && !containsQuotaMount(mounts, mountpoint) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":        fmt.Sprintf("节点未检测到分区 %s 的 quota，已检测分区：%s", mountpoint, strings.Join(mounts, ", ")),
			"quota_mounts": mounts,
		})
		return
	}

	type target struct {
		local string
		soft  float64
		hard  float64
	}
	targets := make([]target, 0)
	if req.AllUsers {
		soft := 0.0
		hard := 0.0
		if req.SoftMB != nil {
			soft = *req.SoftMB
		} else if policy.DefaultSoft != nil {
			soft = *policy.DefaultSoft
		}
		if req.HardMB != nil {
			hard = *req.HardMB
		} else if policy.DefaultHard != nil {
			hard = *policy.DefaultHard
		}
		_, normSoft, normHard, normErr := normalizeDiskQuotaPolicyInput(mountpoint, &soft, &hard)
		if normErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": normErr.Error()})
			return
		}
		if normSoft == nil || normHard == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "全体应用时软/硬配额不能为空"})
			return
		}
		localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 5000)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		seen := map[string]struct{}{}
		for _, u := range localUsers {
			local := strings.TrimSpace(u.LocalUsername)
			if local == "" {
				continue
			}
			if _, ok := seen[local]; ok {
				continue
			}
			seen[local] = struct{}{}
			targets = append(targets, target{local: local, soft: *normSoft, hard: *normHard})
		}
	} else {
		if len(req.Users) == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "users 不能为空"})
			return
		}
		for _, u := range req.Users {
			local := strings.TrimSpace(u.LocalUsername)
			_, normSoft, normHard, normErr := normalizeDiskQuotaPolicyInput(mountpoint, &u.SoftMB, &u.HardMB)
			if local == "" || normErr != nil || normSoft == nil || normHard == nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "users 中存在非法参数（local_username/soft_mb/hard_mb）"})
				return
			}
			targets = append(targets, target{local: local, soft: *normSoft, hard: *normHard})
		}
	}

	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	applied := 0
	skippedAdminMappings := 0
	seen := map[string]struct{}{}
	adminCache := map[string]bool{}
	localMeta := map[string]NodeLocalUser{}
	if rows, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, 5000); err == nil {
		for _, it := range rows {
			local := strings.TrimSpace(it.LocalUsername)
			if local == "" {
				continue
			}
			localMeta[local] = it
		}
	}
	for _, t := range targets {
		if _, ok := seen[t.local]; ok {
			continue
		}
		seen[t.local] = struct{}{}
		meta, ok := localMeta[t.local]
		if !ok {
			meta = NodeLocalUser{LocalUsername: t.local}
		}
		adminMapped, checkErr := s.shouldSkipAdminMappedDiskQuotaTarget(c.Request.Context(), nodeID, meta, adminCache)
		if checkErr == nil && adminMapped {
			skippedAdminMappings++
			continue
		}
		if checkErr != nil {
			log.Printf("skip disk quota target check failed node=%s local=%s err=%v", nodeID, t.local, checkErr)
		}
		s.enqueueNodeAction(nodeID, Action{
			Type:                "set_disk_quota",
			Username:            t.local,
			DiskQuotaMountpoint: mountpoint,
			DiskQuotaSoftMB:     t.soft,
			DiskQuotaHardMB:     t.hard,
			Reason:              fmt.Sprintf("管理员 %s 手动应用节点磁盘配额", operator),
		})
		applied++
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 下发节点磁盘配额，立即同步节点状态", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":                  true,
		"node_id":             nodeID,
		"mountpoint":          mountpoint,
		"applied_users":       applied,
		"skipped_admin_users": skippedAdminMappings,
		"quota_installed":     node.DiskQuotaInstalled,
		"quota_mounts":        mounts,
		"message":             "已下发磁盘配额动作，节点会在约 1 秒内执行",
	})
}

type adminNodeCPULimitUpsertReq struct {
	LocalUsername   string  `json:"local_username"`
	CPUQuotaPercent float64 `json:"cpu_quota_percent"`
	Reason          string  `json:"reason"`
}

type adminNodeMemoryLimitUpsertReq struct {
	LocalUsername string  `json:"local_username"`
	MemoryLimitGB float64 `json:"memory_limit_gb"`
	Reason        string  `json:"reason"`
}

func (s *Server) handleAdminNodeCPULimits(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	rows, err := s.store.ListNodeUserCPULimits(c.Request.Context(), nodeID, "", limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"node_id": nodeID, "rows": rows})
}

func (s *Server) handleAdminNodeCPULimitUpsert(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeCPULimitUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	localUsername := strings.TrimSpace(req.LocalUsername)
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "CPU 限速") {
		return
	}
	if req.CPUQuotaPercent <= 0 || req.CPUQuotaPercent > 100 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cpu_quota_percent 必须在 (0, 100] 范围内"})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("管理员 %s 手动设置限速 %.2f%%", operator, req.CPUQuotaPercent)
	}
	limitRow, err := s.store.UpsertNodeUserCPULimit(c.Request.Context(), nodeID, localUsername, req.CPUQuotaPercent, reason, operator)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.enqueueCPUQuotaAction(nodeID, localUsername, req.CPUQuotaPercent, manualCPUQuotaReason(limitRow), true) {
		s.enqueueNodeAction(nodeID, Action{
			Type:   "force_sync",
			Reason: fmt.Sprintf("管理员 %s 更新手动限速，立即刷新节点状态", operator),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
		"row":            limitRow,
	})
}

func (s *Server) handleAdminNodeCPULimitDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	localUsername := strings.TrimSpace(c.Query("local_username"))
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "解除 CPU 限速") {
		return
	}
	if err := s.store.DeleteNodeUserCPULimit(c.Request.Context(), nodeID, localUsername); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "限速记录不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueCPUQuotaAction(nodeID, localUsername, 0, fmt.Sprintf("管理员 %s 删除手动限速，解除 CPU 限制", operator), true)
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 删除手动限速，立即刷新节点状态", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
	})
}

func (s *Server) handleAdminCPULimits(c *gin.Context) {
	billingUsername := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	rows, err := s.store.ListNodeUserCPULimits(c.Request.Context(), nodeID, billingUsername, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"billing_username": billingUsername,
		"node_id":          nodeID,
		"rows":             rows,
	})
}

func (s *Server) handleAdminNodeMemoryLimits(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	rows, err := s.store.ListNodeUserMemoryLimits(c.Request.Context(), nodeID, "", limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"node_id": nodeID, "rows": rows})
}

func (s *Server) handleAdminNodeMemoryLimitUpsert(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeMemoryLimitUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	localUsername := strings.TrimSpace(req.LocalUsername)
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "内存限制") {
		return
	}
	if req.MemoryLimitGB <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "memory_limit_gb 必须大于 0"})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("管理员 %s 手动设置内存上限 %.2f GB", operator, req.MemoryLimitGB)
	}
	limitRow, err := s.store.UpsertNodeUserMemoryLimit(c.Request.Context(), nodeID, localUsername, req.MemoryLimitGB, reason, operator)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if action, ok := s.nextMemoryLimitAction(nodeID, localUsername, req.MemoryLimitGB, manualMemoryLimitReason(limitRow), true); ok {
		s.enqueueNodeAction(nodeID, action)
		s.enqueueNodeAction(nodeID, Action{
			Type:   "force_sync",
			Reason: fmt.Sprintf("管理员 %s 更新手动内存限制，立即刷新节点状态", operator),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
		"row":            limitRow,
	})
}

func (s *Server) handleAdminNodeMemoryLimitDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	localUsername := strings.TrimSpace(c.Query("local_username"))
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "解除内存限制") {
		return
	}
	if err := s.store.DeleteNodeUserMemoryLimit(c.Request.Context(), nodeID, localUsername); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "内存限制记录不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if action, ok := s.nextMemoryLimitAction(nodeID, localUsername, 0, fmt.Sprintf("管理员 %s 删除手动内存限制，解除内存限额", operator), true); ok {
		s.enqueueNodeAction(nodeID, action)
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 删除手动内存限制，立即刷新节点状态", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
	})
}

func (s *Server) handleAdminMemoryLimits(c *gin.Context) {
	billingUsername := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	rows, err := s.store.ListNodeUserMemoryLimits(c.Request.Context(), nodeID, billingUsername, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"billing_username": billingUsername,
		"node_id":          nodeID,
		"rows":             rows,
	})
}

type adminNodeGPUVisibilityUpsertReq struct {
	LocalUsername string `json:"local_username"`
	GPUIndices    []int  `json:"gpu_indices"`
	// DenyAll=true 表示「完全不可见」。它与「解除限制」都不带 gpu_indices，
	// 解除限制请改用 DELETE 接口，避免空列表再次承担两种语义。
	DenyAll bool   `json:"deny_all"`
	Reason  string `json:"reason"`
}

func (s *Server) handleAdminNodeGPUVisibilityGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	localUsers, err := s.store.ListNodeLocalUsersWithPlatformMapping(c.Request.Context(), nodeID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rows := make([]NodeLocalUser, 0, len(localUsers))
	for _, u := range localUsers {
		if len(u.GPUVisibleIndices) > 0 {
			rows = append(rows, u)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"node_id":   nodeID,
		"gpu_count": node.GPUCount,
		"rows":      rows,
	})
}

func (s *Server) handleAdminNodeGPUVisibilityUpsert(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeGPUVisibilityUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	localUsername := strings.TrimSpace(req.LocalUsername)
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "GPU 可见限制") {
		return
	}
	gpuIndices := normalizeGPUIndices(req.GPUIndices)
	if req.DenyAll && len(gpuIndices) > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "完全不可见时不能同时选择 GPU 编号"})
		return
	}
	if !req.DenyAll && len(gpuIndices) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "gpu_indices 至少选择一个 GPU 编号；如需完全不可见请设置 deny_all=true"})
		return
	}
	if node.GPUCount > 0 {
		for _, idx := range gpuIndices {
			if idx >= node.GPUCount {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("gpu_index 超出节点 GPU 数量：%d（gpu_count=%d）", idx, node.GPUCount)})
				return
			}
		}
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		if req.DenyAll {
			reason = fmt.Sprintf("管理员 %s 设置 GPU 完全不可见", operator)
		} else {
			reason = fmt.Sprintf("管理员 %s 设置 GPU 可见限制：仅可见 GPU %s", operator, gpuIndicesSignature(gpuIndices))
		}
	}
	row, err := s.store.UpsertNodeUserGPUVisibility(c.Request.Context(), nodeID, localUsername, gpuIndices, req.DenyAll, reason, operator)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if action, ok := s.nextGPUVisibilityAction(nodeID, localUsername, gpuIndices, req.DenyAll, reason, true); ok {
		s.enqueueNodeAction(nodeID, action)
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 更新用户 GPU 可见限制，立即刷新节点状态", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
		"gpu_count":      node.GPUCount,
		"applied":        true,
		"deferred":       false,
		"row":            row,
	})
}

func (s *Server) handleAdminNodeGPUVisibilityDelete(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	localUsername := strings.TrimSpace(c.Query("local_username"))
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "解除 GPU 限制") {
		return
	}
	if err := s.store.DeleteNodeUserGPUVisibility(c.Request.Context(), nodeID, localUsername); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "GPU 可见限制记录不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if action, ok := s.nextGPUVisibilityAction(nodeID, localUsername, nil, false, fmt.Sprintf("管理员 %s 解除 GPU 可见限制", operator), true); ok {
		s.enqueueNodeAction(nodeID, action)
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 解除用户 GPU 可见限制，立即刷新节点状态", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
	})
}

func (s *Server) handleAdminGPUVisibility(c *gin.Context) {
	billingUsername := strings.TrimSpace(c.Query("billing_username"))
	nodeID := strings.TrimSpace(c.Query("node_id"))
	limit := parseLimit(c.Query("limit"), 1000, 10000)
	rows, err := s.store.ListNodeUserGPUVisibility(c.Request.Context(), nodeID, billingUsername, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"billing_username": billingUsername,
		"node_id":          nodeID,
		"rows":             rows,
	})
}

func (s *Server) handleAdminNodePriceGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	price, cpuPrice, modelOverrides, err := s.store.GetNodePricePolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	mode := "default"
	if price != nil || cpuPrice != nil {
		mode = "custom"
	}
	defaultCPUPricePerCoreMinute := s.defaultCPUPricePerCoreMinute(c.Request.Context())
	effectiveGPUPricePerMinute := s.cfg.DefaultPricePerMinute
	if price != nil {
		effectiveGPUPricePerMinute = *price
	}
	effectiveCPUPricePerCoreMinute := defaultCPUPricePerCoreMinute
	if cpuPrice != nil {
		effectiveCPUPricePerCoreMinute = *cpuPrice
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                                  true,
		"node_id":                             nodeID,
		"price_per_minute":                    price,
		"cpu_price_per_core_minute":           cpuPrice,
		"effective_price_per_minute":          effectiveGPUPricePerMinute,
		"effective_cpu_price_per_core_minute": effectiveCPUPricePerCoreMinute,
		"model_price_overrides":               nodeModelPriceOverridesToRespRows(modelOverrides),
		"mode":                                mode,
		"default_price_per_minute":            s.cfg.DefaultPricePerMinute,
		"default_cpu_price_per_core_minute":   defaultCPUPricePerCoreMinute,
		"billing_rules": gin.H{
			"gpu_formula":              "每个 GPU 进程每分钟费用 = 节点GPU单价 × GPU卡数",
			"cpu_formula":              "每个进程每分钟CPU费用 = (cpu_percent / 100) × CPU核分钟单价",
			"combined_formula":         "每个进程每分钟总费用 = GPU费用 + CPU费用",
			"sample_interval_seconds":  s.cfg.SampleIntervalSeconds,
			"billing_interval_formula": "最终费用 = 每分钟总费用 × (上报间隔秒数 / 60)",
			"gpu_price_priority": []string{
				"节点按卡型单价（已废弃，保留兼容）",
				"节点GPU单价",
				"全局GPU型号单价(resource_prices)",
				"默认GPU单价(default_price_per_minute)",
			},
			"cpu_price_priority": []string{
				"节点CPU单价",
				"全局CPU单价(resource_prices: CPU_CORE)",
				"默认CPU单价(cpu_price_per_core_minute)",
			},
		},
	})
}

func (s *Server) handleAdminNodePriceSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodePriceSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.PricePerMinute != nil && *req.PricePerMinute < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "price_per_minute 不能为负数"})
		return
	}
	if req.CPUPricePerCoreMinute != nil && *req.CPUPricePerCoreMinute < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cpu_price_per_core_minute 不能为负数"})
		return
	}
	if req.PricePerMinute == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "price_per_minute 不能为空（请按节点设置单价）"})
		return
	}
	if req.UseDefault {
		c.JSON(http.StatusBadRequest, gin.H{"error": "已不支持 use_default，请直接设置该节点单价"})
		return
	}
	if len(req.ModelPriceOverrides) > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "已不支持 model_price_overrides，请仅设置节点单价"})
		return
	}

	prevPrice, prevCPUPrice, prevModelOverrides, err := s.store.GetNodePricePolicy(c.Request.Context(), nodeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	targetPrice := req.PricePerMinute
	targetCPUPrice := req.CPUPricePerCoreMinute
	if targetCPUPrice == nil {
		if prevCPUPrice != nil {
			v := *prevCPUPrice
			targetCPUPrice = &v
		} else {
			v := s.defaultCPUPricePerCoreMinute(c.Request.Context())
			targetCPUPrice = &v
		}
	}
	targetModelOverrides := map[string]float64{}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	if err := s.store.UpsertNodePricePolicy(c.Request.Context(), nodeID, targetPrice, targetCPUPrice, targetModelOverrides, operator); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	mode := "custom"
	defaultCPUPricePerCoreMinute := s.defaultCPUPricePerCoreMinute(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{
		"ok":                                 true,
		"node_id":                            nodeID,
		"previous_price_per_minute":          prevPrice,
		"previous_cpu_price_per_core_minute": prevCPUPrice,
		"previous_model_price_overrides":     nodeModelPriceOverridesToRespRows(prevModelOverrides),
		"price_per_minute":                   targetPrice,
		"cpu_price_per_core_minute":          targetCPUPrice,
		"model_price_overrides":              nodeModelPriceOverridesToRespRows(targetModelOverrides),
		"mode":                               mode,
		"default_price_per_minute":           s.cfg.DefaultPricePerMinute,
		"default_cpu_price_per_core_minute":  defaultCPUPricePerCoreMinute,
	})
}

func (s *Server) handleAdminNodeSSHExclusiveGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	enabled, blockOtherSSH, err := s.store.GetNodeSSHExclusiveConfig(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	users, err := s.store.ListNodeExclusiveUsers(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	gpuAssignments, err := s.store.ListNodeExclusiveGPUAssignments(c.Request.Context(), nodeID, 200000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exemptUsers, err := s.store.ListExemptLocalUsersByNode(c.Request.Context(), nodeID, 200000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	candidates, err := s.store.ListNodeExclusiveCandidates(c.Request.Context(), nodeID, 10000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"node_id":               nodeID,
		"enabled":               enabled,
		"block_other_ssh":       blockOtherSSH,
		"exclusive_users":       users,
		"candidate_local_users": candidates,
		"gpu_count":             node.GPUCount,
		"gpu_assignments":       gpuAssignments,
		"exempt_users":          exemptUsers,
	})
}

type adminNodeExclusiveGPUAssignmentReq struct {
	LocalUsername string `json:"local_username"`
	GPUIndices    []int  `json:"gpu_indices"`
}

type adminNodeSSHExclusiveSetReq struct {
	Enabled        bool                                 `json:"enabled"`
	BlockOtherSSH  *bool                                `json:"block_other_ssh"`
	ExclusiveUsers []string                             `json:"exclusive_users"`
	GPUAssignments []adminNodeExclusiveGPUAssignmentReq `json:"gpu_assignments"`
}

func (s *Server) handleAdminNodeSSHExclusiveSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeSSHExclusiveSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	blockOtherSSH := true
	if req.BlockOtherSSH != nil {
		blockOtherSSH = *req.BlockOtherSSH
	}
	exclusiveUsers := uniqTrim(req.ExclusiveUsers)
	allowedUsers := map[string]struct{}{}
	for _, u := range exclusiveUsers {
		if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, u, "GPU 独享限制") {
			return
		}
		allowedUsers[u] = struct{}{}
	}
	gpuAssignments := make([]NodeExclusiveGPUAssignment, 0, len(req.GPUAssignments))
	for _, item := range req.GPUAssignments {
		u := strings.TrimSpace(item.LocalUsername)
		if u == "" {
			continue
		}
		if _, ok := allowedUsers[u]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("GPU 分配用户 %s 不在独享用户列表中", u)})
			return
		}
		idxSet := map[int]struct{}{}
		idxs := make([]int, 0, len(item.GPUIndices))
		for _, idx := range item.GPUIndices {
			if idx < 0 {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("gpu_index 不能为负数：%d", idx)})
				return
			}
			if node.GPUCount > 0 && idx >= node.GPUCount {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("gpu_index 超出节点 GPU 数量：%d（gpu_count=%d）", idx, node.GPUCount)})
				return
			}
			if _, ok := idxSet[idx]; ok {
				continue
			}
			idxSet[idx] = struct{}{}
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		gpuAssignments = append(gpuAssignments, NodeExclusiveGPUAssignment{
			LocalUsername: u,
			GPUIndices:    idxs,
		})
	}
	sort.Slice(gpuAssignments, func(i, j int) bool {
		return gpuAssignments[i].LocalUsername < gpuAssignments[j].LocalUsername
	})
	if !req.Enabled {
		exclusiveUsers = nil
		gpuAssignments = nil
	}
	if err := s.store.ReplaceNodeExclusiveUsers(c.Request.Context(), nodeID, req.Enabled, blockOtherSSH, exclusiveUsers, gpuAssignments, operator); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exemptUsers, _ := s.store.ListExemptLocalUsersByNode(c.Request.Context(), nodeID, 200000)
	exemptSet := map[string]struct{}{}
	for _, u := range exemptUsers {
		exemptSet[strings.TrimSpace(u)] = struct{}{}
	}
	exemptIgnored := make([]string, 0)
	for _, u := range exclusiveUsers {
		if _, ok := exemptSet[strings.TrimSpace(u)]; ok {
			exemptIgnored = append(exemptIgnored, strings.TrimSpace(u))
		}
	}
	plan := make([]GPUExclusiveAssignment, 0, len(gpuAssignments))
	for _, item := range gpuAssignments {
		plan = append(plan, GPUExclusiveAssignment{
			Username:   item.LocalUsername,
			GPUIndices: item.GPUIndices,
		})
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:                    "set_gpu_exclusive",
		GPUExclusiveEnabled:     req.Enabled,
		GPUExclusiveAssignments: plan,
		Reason:                  fmt.Sprintf("管理员 %s 更新节点独享 GPU 分配策略", operator),
	})
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 更新节点独享策略，立即刷新 SSH 策略缓存", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":                   true,
		"node_id":              nodeID,
		"enabled":              req.Enabled,
		"block_other_ssh":      blockOtherSSH,
		"exclusive_users":      exclusiveUsers,
		"gpu_assignments":      gpuAssignments,
		"exempt_ignored_users": exemptIgnored,
	})
}

func (s *Server) handleAdminNodeViewAccessGet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	allowed, err := s.store.ListNodeViewACL(c.Request.Context(), nodeID, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	powerUsers, err := s.store.ListPowerUsers(c.Request.Context(), 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	candidates := make([]string, 0, len(powerUsers))
	for _, p := range powerUsers {
		if p.CanViewNodes {
			candidates = append(candidates, p.Username)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"node_id":             nodeID,
		"restricted":          len(allowed) > 0,
		"allowed_power_users": allowed,
		"candidates":          candidates,
	})
}

type adminNodeViewAccessSetReq struct {
	Restricted        bool     `json:"restricted"`
	AllowedPowerUsers []string `json:"allowed_power_users"`
}

func (s *Server) handleAdminNodeViewAccessSet(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req adminNodeViewAccessSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	allowed := []string{}
	if req.Restricted {
		allowed = req.AllowedPowerUsers
	}
	if err := s.store.ReplaceNodeViewACL(c.Request.Context(), nodeID, allowed, operator); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                  true,
		"node_id":             nodeID,
		"restricted":          len(allowed) > 0,
		"allowed_power_users": uniqTrim(allowed),
	})
}

func (s *Server) handleAdminNodeSSHUserPlatform(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	localUsername := strings.TrimSpace(c.Param("username"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if nodeID == "" || localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/local_username 不能为空"})
		return
	}
	billing, mapped, err := s.store.ResolveBillingUsername(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	candidate := localUsername
	if mapped && strings.TrimSpace(billing) != "" {
		candidate = strings.TrimSpace(billing)
	}
	exists, err := s.store.IsPlatformUserExists(c.Request.Context(), candidate)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	adminMapping := false
	adminUsername := ""
	if mapped && strings.TrimSpace(billing) != "" {
		adminMapping, err = s.store.IsAdminAccount(c.Request.Context(), strings.TrimSpace(billing))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if adminMapping {
			adminUsername = strings.TrimSpace(billing)
		}
	}
	platform := ""
	realName := ""
	msg := "未在平台开通"
	if exists {
		platform = candidate
		if acc, err := s.store.GetUserAccountByUsername(c.Request.Context(), candidate); err == nil {
			realName = strings.TrimSpace(acc.RealName)
		}
		if mapped {
			msg = "已映射到平台账号"
		} else {
			msg = "节点账号与平台账号同名"
		}
		if adminMapping {
			msg = "已映射到管理员账号"
		}
	} else if mapped {
		msg = "映射存在，但平台账号不存在"
	}
	c.JSON(http.StatusOK, gin.H{
		"node_id":           nodeID,
		"local_username":    localUsername,
		"mapping_exists":    mapped,
		"mapped_username":   billing,
		"platform_exists":   exists,
		"platform_username": platform,
		"admin_mapping":     adminMapping,
		"admin_username":    adminUsername,
		"real_name":         realName,
		"message":           msg,
	})
}

func (s *Server) handleAdminNodeDisconnectAllSSH(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateNodeWide(c, nodeID, "SSH 全体下线") {
		return
	}
	node, err := s.store.GetNodeStatus(c.Request.Context(), nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "kick_ssh_all",
		Reason: fmt.Sprintf("管理员 %s 发起：清理节点 SSH 会话", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"node_id":          nodeID,
		"ssh_active_count": node.SSHActiveCount,
		"message":          "已下发清理指令，节点会在约 1 秒内执行",
		"requested_by":     operator,
		"requested_at":     formatRFC3339InBeijing(time.Now()),
	})
}

func (s *Server) handleAdminNodeKillAllUserProcesses(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateNodeWide(c, nodeID, "清理全部用户进程") {
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "kill_all_user_processes",
		Reason: fmt.Sprintf("管理员 %s 发起：清理节点全部用户进程", operator),
	})
	c.JSON(http.StatusOK, gin.H{
		"ok":           true,
		"node_id":      nodeID,
		"message":      "已下发清理全部用户进程指令，节点会在约 1 秒内执行",
		"requested_by": operator,
		"requested_at": formatRFC3339InBeijing(time.Now()),
	})
}

type adminNodeDisconnectUserReq struct {
	LocalUsername string `json:"local_username"`
}

type adminNodeKillUserProcessesReq struct {
	LocalUsername string `json:"local_username"`
}

func (s *Server) handleAdminNodeDisconnectSSHUser(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req adminNodeDisconnectUserReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	localUsername := strings.TrimSpace(req.LocalUsername)
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "SSH 下线") {
		return
	}

	exempted, err := s.store.IsExempted(c.Request.Context(), nodeID, localUsername)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if exempted {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该账号属于 SSH 豁免账号，已跳过强制下线"})
		return
	}

	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kick_ssh_user",
		Username: localUsername,
		Reason:   fmt.Sprintf("管理员 %s 发起：强制下线 SSH 账号 %s", operator, localUsername),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
		"message":        "已下发强制下线指令，节点会在约 1 秒内执行",
		"requested_by":   operator,
		"requested_at":   formatRFC3339InBeijing(time.Now()),
	})
}

func (s *Server) handleAdminNodeKillUserProcesses(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req adminNodeKillUserProcessesReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	localUsername := strings.TrimSpace(req.LocalUsername)
	if localUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_username 不能为空"})
		return
	}
	if !s.ensurePowerUserCanOperateLocalUser(c, nodeID, localUsername, "清理进程") {
		return
	}

	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:     "kill_all_processes",
		Username: localUsername,
		Reason:   fmt.Sprintf("管理员 %s 发起：强制清理用户 %s 的全部进程", operator, localUsername),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"node_id":        nodeID,
		"local_username": localUsername,
		"message":        fmt.Sprintf("已下发用户 %s 的清理进程指令，节点会在约 1 秒内执行", localUsername),
		"requested_by":   operator,
		"requested_at":   formatRFC3339InBeijing(time.Now()),
	})
}

func (s *Server) handleAdminNodeSyncNow(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	if !s.ensureNodeReadable(c, nodeID) {
		return
	}
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if _, err := s.store.GetNodeStatus(c.Request.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	operator := strings.TrimSpace(fmt.Sprintf("%v", c.GetString("auth_user")))
	if operator == "" {
		operator = "admin"
	}
	s.enqueueNodeAction(nodeID, Action{
		Type:   "force_sync",
		Reason: fmt.Sprintf("管理员 %s 发起：立即同步节点状态", operator),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":           true,
		"node_id":      nodeID,
		"message":      "已下发立即同步指令，节点会在约 1 秒内执行",
		"requested_by": operator,
		"requested_at": formatRFC3339InBeijing(time.Now()),
	})
}

func parseUsageRange(fromStr string, toStr string) (time.Time, bool, time.Time, bool, error) {
	fromStr = strings.TrimSpace(fromStr)
	toStr = strings.TrimSpace(toStr)
	var (
		from    time.Time
		hasFrom bool
		to      time.Time
		hasTo   bool
	)
	if fromStr != "" {
		t, err := parseTimeFlexible(fromStr)
		if err != nil {
			return time.Time{}, false, time.Time{}, false, fmt.Errorf("from 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		from = t
		hasFrom = true
	}
	if toStr != "" {
		t, err := parseTimeFlexible(toStr)
		if err != nil {
			return time.Time{}, false, time.Time{}, false, fmt.Errorf("to 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		if len(toStr) == len("2006-01-02") {
			t = endOfDateForPostgres(t)
		}
		to = t
		hasTo = true
	}
	if hasFrom && hasTo && to.Before(from) {
		return time.Time{}, false, time.Time{}, false, fmt.Errorf("to 不能早于 from")
	}
	return from, hasFrom, to, hasTo, nil
}

func usageRetentionResp(cfg UsageRetentionSettings) gin.H {
	out := gin.H{
		"retention_days":       cfg.RetentionDays,
		"enabled":              cfg.RetentionDays > 0,
		"last_deleted_records": cfg.LastDeletedRecords,
		"last_deleted_mode":    strings.TrimSpace(cfg.LastDeletedMode),
		"last_deleted_by":      strings.TrimSpace(cfg.LastDeletedBy),
	}
	if cfg.LastDeletedAt != nil && !cfg.LastDeletedAt.IsZero() {
		out["last_deleted_at"] = formatRFC3339InBeijing(*cfg.LastDeletedAt)
		out["last_deleted_day"] = inBeijing(*cfg.LastDeletedAt).Format("2006-01-02")
	}
	if cfg.LastDeletedFrom != nil && !cfg.LastDeletedFrom.IsZero() {
		out["last_deleted_from"] = formatRFC3339InBeijing(*cfg.LastDeletedFrom)
	}
	if cfg.LastDeletedTo != nil && !cfg.LastDeletedTo.IsZero() {
		out["last_deleted_to"] = formatRFC3339InBeijing(*cfg.LastDeletedTo)
	}
	return out
}

// usageRollingRetentionCutoff returns the inclusive upper bound of records to
// delete. A retention of N days keeps the exact trailing N*24-hour window; the
// nanosecond subtraction preserves a record exactly on the boundary.
func usageRollingRetentionCutoff(now time.Time, retentionDays int) (time.Time, bool) {
	if retentionDays <= 0 {
		return time.Time{}, false
	}
	now = inBeijing(now)
	return now.AddDate(0, 0, -retentionDays).Add(-time.Nanosecond), true
}

func (s *Server) usageRetentionStatusResp(ctx context.Context, cfg UsageRetentionSettings, previewDays int) (gin.H, error) {
	out := usageRetentionResp(cfg)
	stats, err := s.store.GetUsageRecordStorageStats(ctx)
	if err != nil {
		return nil, err
	}
	out["current_records"] = stats.Records
	if stats.OldestAt != nil {
		out["oldest_record_at"] = formatRFC3339InBeijing(*stats.OldestAt)
	}
	if stats.NewestAt != nil {
		out["newest_record_at"] = formatRFC3339InBeijing(*stats.NewestAt)
	}
	if previewDays < 0 {
		previewDays = cfg.RetentionDays
	}
	out["preview_retention_days"] = previewDays
	cutoff, enabled := usageRollingRetentionCutoff(nowInBeijing(), previewDays)
	if !enabled {
		out["preview_delete_records"] = int64(0)
		return out, nil
	}
	records, estimatedCSVBytes, estimatedDBBytes, err := s.store.EstimateUsageRange(
		ctx, "", "", false, false, time.Time{}, true, cutoff,
	)
	if err != nil {
		return nil, err
	}
	out["preview_cutoff"] = formatRFC3339InBeijing(cutoff)
	out["preview_delete_records"] = records
	out["preview_estimated_csv_bytes"] = estimatedCSVBytes
	out["preview_estimated_db_bytes"] = estimatedDBBytes
	return out, nil
}

type adminUsageRetentionSetReq struct {
	RetentionDays int `json:"retention_days"`
}

func (s *Server) handleAdminUsageRetentionGet(c *gin.Context) {
	cfg, err := s.store.GetUsageRetentionSettings(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	previewDays := -1
	if raw := strings.TrimSpace(c.Query("preview_days")); raw != "" {
		value, convErr := strconv.Atoi(raw)
		if convErr != nil || value < 0 || value > 3650 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "preview_days 需在 0-3650 天之间"})
			return
		}
		previewDays = value
	}
	response, err := s.usageRetentionStatusResp(c.Request.Context(), cfg, previewDays)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, response)
}

func (s *Server) handleAdminUsageRetentionSet(c *gin.Context) {
	var req adminUsageRetentionSetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	if req.RetentionDays < 0 || req.RetentionDays > 3650 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "retention_days 需在 0-3650 天之间"})
		return
	}
	if err := s.store.UpsertUsageRetentionDays(c.Request.Context(), req.RetentionDays); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	cfg, err := s.store.GetUsageRetentionSettings(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	response, err := s.usageRetentionStatusResp(c.Request.Context(), cfg, req.RetentionDays)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, response)
}

func (s *Server) runUsageDeleteWithRecord(
	ctx context.Context,
	billingUsername string,
	localUsername string,
	unregisteredOnly bool,
	hasFrom bool,
	from time.Time,
	hasTo bool,
	to time.Time,
	mode string,
	operator string,
) (int64, int64, int64, int64, error) {
	s.usageDeleteMu.Lock()
	defer s.usageDeleteMu.Unlock()

	recordsBefore, estimatedCSVBytes, estimatedDBBytes, err := s.store.EstimateUsageRange(
		ctx,
		billingUsername,
		localUsername,
		unregisteredOnly,
		hasFrom,
		from,
		hasTo,
		to,
	)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	// 按保留天数自动清理只删原始记录，日汇总永久保留；手动删除会从日汇总中减去被删的量。
	deleted, err := s.store.DeleteUsageRange(
		ctx,
		billingUsername,
		localUsername,
		unregisteredOnly,
		hasFrom,
		from,
		hasTo,
		to,
		mode == "auto",
	)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	var fromPtr *time.Time
	if hasFrom {
		v := from
		fromPtr = &v
	}
	var toPtr *time.Time
	if hasTo {
		v := to
		toPtr = &v
	}
	if recErr := s.store.RecordUsageDeleteRun(ctx, nowInBeijing(), fromPtr, toPtr, deleted, mode, operator); recErr != nil {
		log.Printf("记录 usage 删除结果失败 mode=%s operator=%s err=%v", mode, operator, recErr)
	}
	return recordsBefore, deleted, estimatedCSVBytes, estimatedDBBytes, nil
}

func (s *Server) runUsageAutoDeleteOnce(ctx context.Context) error {
	cfg, err := s.store.GetUsageRetentionSettings(ctx)
	if err != nil {
		return err
	}
	if cfg.RetentionDays <= 0 {
		return nil
	}
	cutoff, enabled := usageRollingRetentionCutoff(nowInBeijing(), cfg.RetentionDays)
	if !enabled {
		return nil
	}
	_, deleted, estimatedCSVBytes, estimatedDBBytes, err := s.runUsageDeleteWithRecord(
		ctx,
		"",
		"",
		false,
		false,
		time.Time{},
		true,
		cutoff,
		"auto",
		"system",
	)
	if err != nil {
		return err
	}
	log.Printf("usage 自动删除完成 retention_days=%d cutoff=%s deleted=%d estimated_csv_bytes=%d estimated_db_bytes=%d",
		cfg.RetentionDays,
		formatRFC3339InBeijing(cutoff),
		deleted,
		estimatedCSVBytes,
		estimatedDBBytes,
	)
	return nil
}

func (s *Server) StartUsageAutoDeleteScheduler(ctx context.Context) {
	run := func() {
		runCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := s.runUsageAutoDeleteOnce(runCtx); err != nil {
			log.Printf("usage 自动删除任务异常：%v", err)
		}
	}
	go func() {
		run()
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}

func (s *Server) parseUsageAdminFilter(c *gin.Context) (string, string, bool) {
	billingUsername := strings.TrimSpace(c.Query("billing_username"))
	if billingUsername == "" {
		billingUsername = strings.TrimSpace(c.Query("username"))
	}
	localUsername := strings.TrimSpace(c.Query("local_username"))
	unregisteredOnly := strings.TrimSpace(c.Query("unregistered_only")) == "1"
	return billingUsername, localUsername, unregisteredOnly
}

func (s *Server) handleAdminUsageDays(c *gin.Context) {
	billingUsername, localUsername, unregisteredOnly := s.parseUsageAdminFilter(c)
	from, hasFrom, to, hasTo, err := parseUsageRange(c.Query("from"), c.Query("to"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	days, err := s.store.ListUsageDateStats(c.Request.Context(), billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to, 4000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"days": days})
}

func (s *Server) handleAdminUsageRangeEstimate(c *gin.Context) {
	billingUsername, localUsername, unregisteredOnly := s.parseUsageAdminFilter(c)
	fromStr := strings.TrimSpace(c.Query("from"))
	toStr := strings.TrimSpace(c.Query("to"))
	from, hasFrom, to, hasTo, err := parseUsageRange(fromStr, toStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !hasFrom || !hasTo {
		c.JSON(http.StatusBadRequest, gin.H{"error": "from/to 不能为空"})
		return
	}
	records, estimatedCSVBytes, estimatedDBBytes, err := s.store.EstimateUsageRange(c.Request.Context(), billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"from":                formatRFC3339InBeijing(from),
		"to":                  formatRFC3339InBeijing(to),
		"records":             records,
		"estimated_csv_bytes": estimatedCSVBytes,
		"estimated_db_bytes":  estimatedDBBytes,
	})
}

type adminUsageDeleteRangeReq struct {
	From             string `json:"from"`
	To               string `json:"to"`
	BillingUsername  string `json:"billing_username"`
	LocalUsername    string `json:"local_username"`
	UnregisteredOnly bool   `json:"unregistered_only"`
	Confirm          bool   `json:"confirm"`
}

func (s *Server) handleAdminUsageDeleteRange(c *gin.Context) {
	var req adminUsageDeleteRangeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不合法"})
		return
	}
	if !req.Confirm {
		c.JSON(http.StatusBadRequest, gin.H{"error": "删除前请显式确认 confirm=true"})
		return
	}
	from, hasFrom, to, hasTo, err := parseUsageRange(req.From, req.To)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !hasFrom || !hasTo {
		c.JSON(http.StatusBadRequest, gin.H{"error": "from/to 不能为空"})
		return
	}
	operator := strings.TrimSpace(c.GetString("auth_user"))
	if operator == "" {
		operator = "admin"
	}
	recordsBefore, deleted, estimatedCSVBytes, estimatedDBBytes, err := s.runUsageDeleteWithRecord(
		c.Request.Context(),
		strings.TrimSpace(req.BillingUsername),
		strings.TrimSpace(req.LocalUsername),
		req.UnregisteredOnly,
		hasFrom,
		from,
		hasTo,
		to,
		"manual",
		operator,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                  true,
		"from":                formatRFC3339InBeijing(from),
		"to":                  formatRFC3339InBeijing(to),
		"records_before":      recordsBefore,
		"deleted_records":     deleted,
		"estimated_csv_bytes": estimatedCSVBytes,
		"estimated_db_bytes":  estimatedDBBytes,
	})
}

func (s *Server) handleAdminUsageExportCSV(c *gin.Context) {
	billingUsername, localUsername, unregisteredOnly := s.parseUsageAdminFilter(c)
	fromStr := strings.TrimSpace(c.Query("from"))
	toStr := strings.TrimSpace(c.Query("to"))
	limit := 20000
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit <= 0 || limit > 200000 {
		limit = 20000
	}

	from, hasFrom, to, hasTo, err := parseUsageRange(fromStr, toStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	rows, err := s.store.queryUsageRows(ctx, billingUsername, localUsername, unregisteredOnly, hasFrom, from, hasTo, to, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	filename := "usage_export.csv"
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))

	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"timestamp", "node_id", "billing_username", "local_username", "cpu_percent", "memory_mb", "cost", "gpu_usage_json"})

	for rows.Next() {
		var nodeID, user, localUsername string
		var ts time.Time
		var cpuPercent, memoryMB, cost float64
		var gpuUsage string
		if err := rows.Scan(&nodeID, &user, &ts, &cpuPercent, &memoryMB, &gpuUsage, &cost, &localUsername); err != nil {
			c.Status(http.StatusInternalServerError)
			return
		}
		_ = w.Write([]string{
			formatRFC3339InBeijing(ts),
			nodeID,
			user,
			localUsername,
			fmt.Sprintf("%.4f", cpuPercent),
			fmt.Sprintf("%.4f", memoryMB),
			fmt.Sprintf("%.4f", cost),
			gpuUsage,
		})
	}
	w.Flush()
}

type adminMailTestReq struct {
	Username string `json:"username"`
}

type adminMailSendReq struct {
	AllUsers  bool     `json:"all_users"`
	Usernames []string `json:"usernames"`
	Subject   string   `json:"subject"`
	Body      string   `json:"body"`
}

type adminMailSendResult struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Success  bool   `json:"success"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) handleAdminMailTest(c *gin.Context) {
	var req adminMailTestReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username 不能为空"})
		return
	}
	email, err := s.store.GetUserEmailByUsername(c.Request.Context(), username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "该用户没有注册邮箱"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	settings, err := s.store.GetMailSettings(c.Request.Context(), s.cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	platformName := s.platformName(c.Request.Context())
	subject := platformName + " 邮件配置测试"
	body := fmt.Sprintf("你好 %s，\n\n这是一封测试邮件，表示管理员已成功配置 SMTP。\n时间：%s\n\n%s 团队", username, formatRFC3339InBeijing(time.Now()), platformName)
	if err := sendResetPasswordMail(settings, email, subject, body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "发送失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "email": email})
}

func (s *Server) handleAdminMailSend(c *gin.Context) {
	var req adminMailSendReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Subject = strings.TrimSpace(req.Subject)
	req.Body = strings.TrimSpace(req.Body)
	if req.Subject == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "subject 不能为空"})
		return
	}
	if req.Body == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "body 不能为空"})
		return
	}
	if !req.AllUsers && len(req.Usernames) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择收件用户，或勾选发送给全部用户"})
		return
	}

	settings, err := s.store.GetMailSettings(c.Request.Context(), s.cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	usernames := req.Usernames
	if req.AllUsers {
		usernames = nil
	}
	recipients, err := s.store.ListUserMailRecipients(c.Request.Context(), usernames, 20000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if len(recipients) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "没有可发送的收件用户（请检查目标用户是否存在且填写了邮箱）"})
		return
	}

	results := make([]adminMailSendResult, 0, len(recipients))
	okCount := 0
	failCount := 0
	for _, u := range recipients {
		to := strings.TrimSpace(u.Email)
		if to == "" {
			failCount++
			results = append(results, adminMailSendResult{
				Username: u.Username,
				Email:    to,
				Success:  false,
				Error:    "该用户未配置邮箱",
			})
			continue
		}
		body := req.Body
		body = strings.ReplaceAll(body, "{{username}}", u.Username)
		body = strings.ReplaceAll(body, "{{real_name}}", u.RealName)
		if err := sendPlainTextMail(settings, to, req.Subject, body); err != nil {
			failCount++
			results = append(results, adminMailSendResult{
				Username: u.Username,
				Email:    to,
				Success:  false,
				Error:    err.Error(),
			})
			continue
		}
		okCount++
		results = append(results, adminMailSendResult{
			Username: u.Username,
			Email:    to,
			Success:  true,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":      failCount == 0,
		"total":   len(recipients),
		"success": okCount,
		"failed":  failCount,
		"results": results,
	})
}

func (s *Server) handleMetrics(c *gin.Context) {
	var data MetricsData
	if err := c.ShouldBindJSON(&data); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	data.NodeID = strings.TrimSpace(data.NodeID)
	if data.NodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if !s.authorizeAgentNode(c, data.NodeID) {
		return
	}
	data.ReportID = strings.TrimSpace(data.ReportID)
	if data.ReportID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "report_id 不能为空（用于幂等防重）"})
		return
	}
	s.sweepNodeBindFailures(c.Request.Context(), data.NodeID)

	reportTS, err := time.Parse(time.RFC3339, strings.TrimSpace(data.Timestamp))
	if err != nil {
		// 补报必须带有效的上报时间：否则无法判断它是否早于 metric_reports 的保留期，可能重复入账。
		if data.Replay && s.cfg.metricsMaxReportAge() > 0 {
			s.metr.observeReportTooOld()
			log.Printf("[warn] /api/metrics 拒收没有有效上报时间的补报：node=%s report_id=%s timestamp=%q", data.NodeID, data.ReportID, data.Timestamp)
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "补报缺少有效的上报时间（RFC3339），已拒收（不再入账）"})
			return
		}
		// 允许 Agent 不传或传错时间，控制器兜底为当前时间
		reportTS = nowInBeijing()
	}
	reportTS = inBeijing(reportTS)
	// 过旧的上报（通常是离线很久后的补报）直接 422 拒收，agent 会把它移入死信队列不再重试。
	// metric_reports 只保留 telemetry_retention_days 天，更早的 report_id 已无法去重，入账会重复扣费。
	if maxAge := s.cfg.metricsMaxReportAge(); maxAge > 0 {
		if age := nowInBeijing().Sub(reportTS); age > maxAge {
			s.metr.observeReportTooOld()
			log.Printf(
				"[warn] /api/metrics 拒收过旧上报：node=%s report_id=%s replay=%v replay_attempts=%d report_ts=%s age=%s max_age=%s",
				data.NodeID,
				data.ReportID,
				data.Replay,
				data.ReplayAttempts,
				formatRFC3339InBeijing(reportTS),
				age.Round(time.Minute),
				maxAge,
			)
			c.JSON(http.StatusUnprocessableEntity, gin.H{
				"error": fmt.Sprintf("上报时间 %s 距今超过 %d 小时，已拒收（不再入账）", formatRFC3339InBeijing(reportTS), int(maxAge/time.Hour)),
			})
			return
		}
	}

	// 先做轻量清洗：去掉无效记录，避免污染账单
	cleaned := make([]UserProcess, 0, len(data.Users))
	regularAccounts := reportedRegularAccounts(data.LocalUsers)
	droppedSystem := 0
	for _, p := range data.Users {
		p.Username = strings.TrimSpace(p.Username)
		if p.Username == "" || p.PID <= 0 {
			continue
		}
		// 系统账号（守护进程）的进程不计费，也不会因此自动创建 users 积分行。
		if isNodeSystemAccount(p.Username, regularAccounts) {
			droppedSystem++
			continue
		}
		p.Command = sanitizeProcessCommand(p.Command)
		// CPU-only 进程也允许进入：后续按 CPUPercent 决定是否计费
		cleaned = append(cleaned, p)
	}
	data.Users = cleaned
	s.metr.observeSystemAccountProcessesDropped(droppedSystem)

	ctx := c.Request.Context()
	actions, err := s.processMetrics(ctx, data, reportTS)
	if err != nil {
		status := metricsProcessingErrorStatus(err)
		s.metr.observeReportFailure(status)
		log.Printf(
			"[error] /api/metrics 处理失败：status=%d node=%s report_id=%s replay=%v replay_attempts=%d report_ts=%s session=%s agent=%s processes=%d err=%v",
			status,
			data.NodeID,
			data.ReportID,
			data.Replay,
			data.ReplayAttempts,
			formatRFC3339InBeijing(reportTS),
			shortAgentSessionID(data.AgentSessionID),
			strings.TrimSpace(data.AgentVersion),
			len(data.Users),
			err,
		)
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	if data.Replay {
		// 补报只入账。节点快照已过期，不用它确认账号动作；补报响应不会被节点执行，也不租出持久化动作。
		c.JSON(http.StatusOK, ControllerResponse{Actions: []Action{}})
		return
	}
	if reconciled, reconcileErr := s.store.ReconcileNodeAccountActionsFromSnapshot(ctx, data.NodeID, data.LocalUsers); reconcileErr != nil {
		log.Printf("[warn] 使用节点快照确认账号动作失败：node=%s err=%v", data.NodeID, reconcileErr)
	} else if reconciled > 0 {
		log.Printf("节点账号动作由最新快照确认完成：node=%s jobs=%d", data.NodeID, reconciled)
	}
	durableActions, leaseErr := s.store.LeaseNodeAccountActions(ctx, data.NodeID, nodeActionDispatchBatch)
	if leaseErr != nil {
		log.Printf("[warn] 节点账号持久化动作租约失败：node=%s err=%v", data.NodeID, leaseErr)
	} else {
		actions = append(actions, durableActions...)
	}
	c.JSON(http.StatusOK, ControllerResponse{Actions: actions})
}

func (s *Server) handleNodeActions(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Query("node_id"))
	if nodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id 不能为空"})
		return
	}
	if !s.authorizeAgentNode(c, nodeID) {
		return
	}
	s.sweepNodeBindFailures(c.Request.Context(), nodeID)
	actions := s.popNodeActions(nodeID)
	durableActions, err := s.store.LeaseNodeAccountActions(c.Request.Context(), nodeID, nodeActionDispatchBatch)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取持久化节点动作失败: " + err.Error()})
		return
	}
	actions = append(actions, durableActions...)
	c.JSON(http.StatusOK, ControllerResponse{Actions: actions})
}

type nodeActionResultReq struct {
	NodeID      string `json:"node_id"`
	ActionToken string `json:"action_token"`
	Success     bool   `json:"success"`
	Error       string `json:"error"`
}

func (s *Server) handleNodeActionResult(c *gin.Context) {
	jobID, err := strconv.ParseInt(strings.TrimSpace(c.Param("id")), 10, 64)
	if err != nil || jobID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action id 不合法"})
		return
	}
	var req nodeActionResultReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.ActionToken = strings.TrimSpace(req.ActionToken)
	if req.NodeID == "" || req.ActionToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id/action_token 不能为空"})
		return
	}
	if !s.authorizeAgentNode(c, req.NodeID) {
		return
	}
	result, err := s.store.CompleteNodeAccountAction(
		c.Request.Context(), jobID, req.NodeID, req.ActionToken, req.Success, req.Error,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !result.Accepted {
		// 回执可能因网络延迟晚于租约或密钥重发；返回 200 让 agent
		// 停止重发，但绝不让过期 token 改变当前任务状态。
		c.JSON(http.StatusOK, gin.H{"ok": true, "accepted": false, "status": result.Status})
		return
	}
	if req.Success {
		s.enqueueNodeAction(req.NodeID, Action{
			Type:   "force_sync",
			Reason: fmt.Sprintf("持久化节点账号动作 %d 执行成功，刷新本地用户快照", jobID),
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "accepted": true, "status": result.Status})
}

type haSummary struct {
	UsersCount          int64  `json:"users_count"`
	UserAccountsCount   int64  `json:"user_accounts_count"`
	NodeAccountsCount   int64  `json:"node_accounts_count"`
	WhitelistCount      int64  `json:"whitelist_count"`
	BlacklistCount      int64  `json:"blacklist_count"`
	ExemptionsCount     int64  `json:"exemptions_count"`
	UsageRecordsCount   int64  `json:"usage_records_count"`
	PendingRequests     int64  `json:"pending_requests_count"`
	ProfilePendingCount int64  `json:"profile_pending_count"`
	LatestUsageAt       string `json:"latest_usage_at"`
	LatestNodeSeenAt    string `json:"latest_node_seen_at"`
	Digest              string `json:"digest"`
}

type haNodeStatus struct {
	Enabled             bool      `json:"enabled"`
	Node                string    `json:"node"`
	Role                string    `json:"role"`
	ListenAddr          string    `json:"listen_addr"`
	CheckedAt           time.Time `json:"checked_at"`
	Summary             haSummary `json:"summary"`
	AppVersion          string    `json:"app_version"`
	AppCommit           string    `json:"app_commit,omitempty"`
	AppBuildAt          string    `json:"app_build_at,omitempty"`
	AppBinarySHA256     string    `json:"app_binary_sha256,omitempty"`
	StartedAt           string    `json:"started_at,omitempty"`
	UptimeSeconds       int64     `json:"uptime_seconds,omitempty"`
	DatabaseFingerprint string    `json:"database_fingerprint,omitempty"`
}

func (s *Server) queryCount(ctx context.Context, q string) int64 {
	var n int64
	if err := s.store.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
		return 0
	}
	return n
}

func (s *Server) queryMaxTime(ctx context.Context, q string) string {
	var t sql.NullTime
	if err := s.store.db.QueryRowContext(ctx, q).Scan(&t); err != nil {
		return ""
	}
	if !t.Valid {
		return ""
	}
	return formatRFC3339InBeijing(t.Time)
}

func (s *Server) buildHASummary(ctx context.Context) haSummary {
	out := haSummary{
		UsersCount:          s.queryCount(ctx, `SELECT COUNT(1) FROM users`),
		UserAccountsCount:   s.queryCount(ctx, `SELECT COUNT(1) FROM user_accounts`),
		NodeAccountsCount:   s.queryCount(ctx, `SELECT COUNT(1) FROM user_node_accounts`),
		WhitelistCount:      s.queryCount(ctx, `SELECT COUNT(1) FROM ssh_whitelist`),
		BlacklistCount:      s.queryCount(ctx, `SELECT COUNT(1) FROM ssh_blacklist`),
		ExemptionsCount:     s.queryCount(ctx, `SELECT COUNT(1) FROM ssh_exemptions`),
		UsageRecordsCount:   s.queryCount(ctx, `SELECT COUNT(1) FROM usage_records`),
		PendingRequests:     s.queryCount(ctx, `SELECT COUNT(1) FROM user_requests WHERE status='pending'`),
		ProfilePendingCount: s.queryCount(ctx, `SELECT COUNT(1) FROM profile_change_requests WHERE status='pending'`),
		LatestUsageAt:       s.queryMaxTime(ctx, `SELECT MAX(timestamp) FROM usage_records`),
		LatestNodeSeenAt:    s.queryMaxTime(ctx, `SELECT MAX(last_seen_at) FROM nodes`),
	}
	raw := fmt.Sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%s|%s",
		out.UsersCount,
		out.UserAccountsCount,
		out.NodeAccountsCount,
		out.WhitelistCount,
		out.BlacklistCount,
		out.ExemptionsCount,
		out.UsageRecordsCount,
		out.PendingRequests,
		out.ProfilePendingCount,
		out.LatestUsageAt,
		out.LatestNodeSeenAt,
	)
	sum := sha256.Sum256([]byte(raw))
	out.Digest = hex.EncodeToString(sum[:])
	return out
}

func (s *Server) localHAStatus(ctx context.Context) haNodeStatus {
	buildInfo := currentControllerBuildInfo()
	now := nowInBeijing()
	startedAtText := ""
	uptimeSeconds := int64(0)
	if !buildInfo.StartedAt.IsZero() {
		startedAtText = formatRFC3339InBeijing(buildInfo.StartedAt)
		if now.After(buildInfo.StartedAt) {
			uptimeSeconds = int64(now.Sub(buildInfo.StartedAt) / time.Second)
		}
	}
	databaseSum := sha256.Sum256([]byte(strings.TrimSpace(s.cfg.DatabaseDSN)))
	return haNodeStatus{
		Enabled:             s.cfg.HAEnabled,
		Node:                strings.TrimSpace(s.cfg.HANode),
		Role:                strings.TrimSpace(strings.ToLower(s.cfg.HARole)),
		ListenAddr:          strings.TrimSpace(s.cfg.ListenAddr),
		CheckedAt:           now,
		Summary:             s.buildHASummary(ctx),
		AppVersion:          strings.TrimSpace(buildInfo.Version),
		AppCommit:           strings.TrimSpace(buildInfo.Commit),
		AppBuildAt:          strings.TrimSpace(buildInfo.BuildAt),
		AppBinarySHA256:     strings.TrimSpace(buildInfo.BinarySHA256),
		StartedAt:           startedAtText,
		UptimeSeconds:       uptimeSeconds,
		DatabaseFingerprint: hex.EncodeToString(databaseSum[:]),
	}
}

func matchHAAppVersion(local haNodeStatus, peer haNodeStatus) bool {
	localBin := strings.TrimSpace(local.AppBinarySHA256)
	peerBin := strings.TrimSpace(peer.AppBinarySHA256)
	if localBin != "" && peerBin != "" {
		return strings.EqualFold(localBin, peerBin)
	}
	localCommit := strings.TrimSpace(local.AppCommit)
	peerCommit := strings.TrimSpace(peer.AppCommit)
	if localCommit != "" && peerCommit != "" {
		return strings.EqualFold(localCommit, peerCommit)
	}
	localVer := strings.TrimSpace(local.AppVersion)
	peerVer := strings.TrimSpace(peer.AppVersion)
	if localVer != "" && peerVer != "" {
		return strings.EqualFold(localVer, peerVer)
	}
	return false
}

func (s *Server) handleHAStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": s.localHAStatus(c.Request.Context())})
}

func (s *Server) handleAdminHAStatus(c *gin.Context) {
	local := s.localHAStatus(c.Request.Context())
	peerURL := strings.TrimSpace(s.cfg.HAPeerURL)
	if !s.cfg.HAEnabled || isPlaceholderHAValue(peerURL) {
		c.JSON(http.StatusOK, gin.H{
			"enabled":       s.cfg.HAEnabled,
			"local":         local,
			"peer":          nil,
			"in_sync":       false,
			"version_match": false,
			"message":       "未配置容灾对端",
		})
		return
	}

	peerEndpoint := strings.TrimRight(peerURL, "/") + "/api/ha/status"
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, peerEndpoint, nil)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":       s.cfg.HAEnabled,
			"local":         local,
			"peer":          gin.H{"reachable": false, "error": err.Error(), "url": peerURL},
			"in_sync":       false,
			"version_match": false,
		})
		return
	}
	if tok := strings.TrimSpace(s.cfg.HAToken); tok != "" {
		req.Header.Set("X-HA-Token", tok)
	}
	req.Header.Set("X-Agent-Token", strings.TrimSpace(s.cfg.AgentToken))
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":       s.cfg.HAEnabled,
			"local":         local,
			"peer":          gin.H{"reachable": false, "error": err.Error(), "url": peerURL},
			"in_sync":       false,
			"version_match": false,
		})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		c.JSON(http.StatusOK, gin.H{
			"enabled":       s.cfg.HAEnabled,
			"local":         local,
			"peer":          gin.H{"reachable": false, "error": fmt.Sprintf("status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(body))), "url": peerURL},
			"in_sync":       false,
			"version_match": false,
		})
		return
	}
	var peerWrap struct {
		Status haNodeStatus `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&peerWrap); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":       s.cfg.HAEnabled,
			"local":         local,
			"peer":          gin.H{"reachable": false, "error": "解析对端状态失败: " + err.Error(), "url": peerURL},
			"in_sync":       false,
			"version_match": false,
		})
		return
	}
	summaryMatch := peerWrap.Status.Summary.Digest != "" && peerWrap.Status.Summary.Digest == local.Summary.Digest
	sameDatabase := local.DatabaseFingerprint != "" && local.DatabaseFingerprint == peerWrap.Status.DatabaseFingerprint
	// 独立数据库只比较条数会产生假阳性；只有确认连接同一数据库时才声明实时一致。
	inSync := sameDatabase && summaryMatch
	versionMatch := matchHAAppVersion(local, peerWrap.Status)
	c.JSON(http.StatusOK, gin.H{
		"enabled":       s.cfg.HAEnabled,
		"local":         local,
		"peer":          gin.H{"reachable": true, "url": peerURL, "status": peerWrap.Status},
		"in_sync":       inSync,
		"summary_match": summaryMatch,
		"same_database": sameDatabase,
		"version_match": versionMatch,
		"note":          "建议主备控制器连接同一个 PostgreSQL 数据库以实现自动同步与恢复后一致性",
		"checked":       formatRFC3339InBeijing(time.Now()),
		"peer_url":      peerURL,
	})
}

func (s *Server) processMetrics(ctx context.Context, data MetricsData, reportTS time.Time) ([]Action, error) {
	now := time.Now()
	// 补报：节点重放 pending.jsonl 里此前没送达的上报。补报只入账（写用量、扣积分）；
	// 其中的节点快照已经过期，不更新节点状态和本地账号、不清理“消失”的账号、不生成动作，
	// 也不参与 agent 会话判断，否则旧会话的补报会让会话来回切换并触发整节点策略重下发。
	replay := data.Replay
	skipMissingUserCleanup := false
	previousSessionID, sessionChanged, sessionFirstObserved := "", false, false
	if !replay {
		// 会话只在本次上报的事务提交后才记录（见事务之后的 noteAgentSession）。
		previousSessionID, sessionChanged, sessionFirstObserved = s.peekAgentSession(data.NodeID, data.AgentSessionID)
		if sessionChanged || (sessionFirstObserved && s.hasNodeRuntimePolicyState(data.NodeID)) {
			skipMissingUserCleanup = true
		}
	}
	forceRuntimeSync := skipMissingUserCleanup
	var runtimeSnapshot nodeRuntimePolicySnapshot
	if !replay {
		// 事务内会改写运行态策略缓存；事务失败时恢复快照，缓存才不会与节点实际状态脱节。
		runtimeSnapshot = s.snapshotNodeRuntimePolicyState(data.NodeID)
		if skipMissingUserCleanup {
			s.clearNodeRuntimePolicyState(data.NodeID)
		}
	}
	var systemServicesCheckedAt *time.Time
	if raw := strings.TrimSpace(data.SystemServicesCheckedAt); raw != "" {
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			v := inBeijing(ts)
			systemServicesCheckedAt = &v
		}
	}
	intervalSeconds := s.cfg.SampleIntervalSeconds
	if data.IntervalSeconds > 0 && data.IntervalSeconds <= 600 {
		intervalSeconds = data.IntervalSeconds
	}
	intervalMinutes := float64(intervalSeconds) / 60.0
	if intervalMinutes <= 0 {
		intervalMinutes = 1
	}

	type billingAgg struct {
		cost   float64
		locals map[string]struct{} // local_username set
	}
	billingAggs := make(map[string]*billingAgg)
	usageRecords := 0
	gpuProcCount := 0
	cpuProcCount := 0
	costTotal := 0.0
	cpuPercentSum := 0.0
	memoryMBSum := 0.0
	cleanupMappings := 0
	cleanupCPULimits := 0
	cleanupMemoryLimits := 0
	cleanupGPUVisibility := 0

	var actions []Action
	duplicate := false

	err := s.store.WithTx(ctx, func(tx *sql.Tx) error {
		inserted, err := s.store.TryInsertReportTx(ctx, tx, data.ReportID, data.NodeID, reportTS, intervalSeconds)
		if err != nil {
			return err
		}
		if !inserted {
			duplicate = true
			return nil
		}

		priceRows, err := s.store.LoadPricesTx(ctx, tx)
		if err != nil {
			return err
		}
		priceIndex := NewPriceIndex(priceRows)
		cpuPricePerCoreMinute := s.cfg.CPUPricePerCoreMinute
		if v, ok := priceIndex.MatchPrice("CPU_CORE"); ok {
			cpuPricePerCoreMinute = v
		}
		nodePriceOverride, nodeCPUPriceOverride, nodeModelPriceOverrides, err := s.store.GetNodePricePolicyTx(ctx, tx, data.NodeID)
		if err != nil {
			return err
		}
		if nodeCPUPriceOverride != nil {
			cpuPricePerCoreMinute = *nodeCPUPriceOverride
		}
		nodeModelPriceRows := make([]PriceRow, 0, len(nodeModelPriceOverrides))
		for model, price := range nodeModelPriceOverrides {
			nodeModelPriceRows = append(nodeModelPriceRows, PriceRow{Model: model, Price: price})
		}
		nodeModelPriceIndex := NewPriceIndex(nodeModelPriceRows)
		nodePointsPolicy, err := s.store.GetNodePointsInterceptPolicyTx(ctx, tx, data.NodeID)
		if err != nil {
			return err
		}
		nodeThrottleThreshold, nodeLimitedCPUQuota, nodeBlockedCPUQuota, nodeOverdraftMemoryLimitGB := s.resolveNodePointsInterceptPolicyValues(nodePointsPolicy)
		monthlyCfg, err := s.store.LoadMonthlyPointsConfigTx(ctx, tx)
		if err != nil {
			return err
		}
		// 语义约定：积分拦截开关“开启” => 正常扣分与限速；“关闭” => 不扣分且不限速。
		nodePointsBillingEnabled := nodePointsPolicy.Enabled
		nodeManualCPULimits := make(map[string]NodeUserCPULimit)
		if limits, err := s.store.ListNodeUserCPULimitsByNodeTx(ctx, tx, data.NodeID, 10000); err != nil {
			return err
		} else {
			for _, l := range limits {
				local := strings.TrimSpace(l.LocalUsername)
				if local == "" {
					continue
				}
				nodeManualCPULimits[local] = l
			}
		}
		nodeManualMemoryLimits := make(map[string]NodeUserMemoryLimit)
		if limits, err := s.store.ListNodeUserMemoryLimitsByNodeTx(ctx, tx, data.NodeID, 10000); err != nil {
			return err
		} else {
			for _, l := range limits {
				local := strings.TrimSpace(l.LocalUsername)
				if local == "" {
					continue
				}
				nodeManualMemoryLimits[local] = l
			}
		}
		nodeManualGPUVisibility := make(map[string]NodeUserGPUVisibility)
		if limits, err := s.store.ListNodeUserGPUVisibilityByNodeTx(ctx, tx, data.NodeID, 10000); err != nil {
			return err
		} else {
			for _, l := range limits {
				local := strings.TrimSpace(l.LocalUsername)
				if local == "" {
					continue
				}
				nodeManualGPUVisibility[local] = l
			}
		}

		// 同一台节点的映射/积分绕过名单在一次上报内复用，避免对每个进程重复查库。
		resolveCache := make(map[string]string) // local_username -> billing_username（未绑定时为自身）
		pointsBypassCache := make(map[string]bool)
		isPointsBypassLocal := func(localUsername string) (bool, error) {
			localUsername = strings.TrimSpace(localUsername)
			if localUsername == "" {
				return false, nil
			}
			if v, ok := pointsBypassCache[localUsername]; ok {
				return v, nil
			}
			bypassed, err := s.store.IsPointsBypassUser(ctx, data.NodeID, localUsername)
			if err != nil {
				return false, err
			}
			pointsBypassCache[localUsername] = bypassed
			return bypassed, nil
		}
		miningEvidenceByUser := make(map[string][]map[string]any)
		billedLocalUsers := make(map[string]struct{})
		billedGPUByBillingUser := make(map[string]map[string]struct{})

		for _, proc := range data.Users {
			localUsername := strings.TrimSpace(proc.Username)
			if localUsername == "" {
				continue
			}
			cmdRaw := strings.TrimSpace(proc.Command)
			if indicators := detectMiningIndicators(cmdRaw); len(indicators) > 0 {
				if len(miningEvidenceByUser[localUsername]) < 5 {
					miningEvidenceByUser[localUsername] = append(miningEvidenceByUser[localUsername], map[string]any{
						"pid":            proc.PID,
						"command":        cmdRaw,
						"indicators":     indicators,
						"cpu_percent":    round4(proc.CPUPercent),
						"gpu_card_count": len(proc.GPUUsage),
					})
				}
			}
			pointsBypassed, err := isPointsBypassLocal(localUsername)
			if err != nil {
				return err
			}

			billingUsername, ok := resolveCache[localUsername]
			if !ok {
				mapped, found, err := s.store.ResolveBillingUsernameTx(ctx, tx, data.NodeID, localUsername)
				if err != nil {
					return err
				}
				if found && strings.TrimSpace(mapped) != "" {
					billingUsername = mapped
				} else {
					billingUsername = localUsername
				}
				resolveCache[localUsername] = billingUsername
			}

			gpuCost := 0.0
			if len(proc.GPUUsage) > 0 {
				if nodePointsBillingEnabled && !pointsBypassed {
					seenGPU := billedGPUByBillingUser[billingUsername]
					if seenGPU == nil {
						seenGPU = make(map[string]struct{})
						billedGPUByBillingUser[billingUsername] = seenGPU
					}
					chargeableGPUUsage := ChargeableGPUUsageForBilling(proc.GPUUsage, seenGPU)
					// GPU 单价按分钟计，与 CPU 一样乘以本次上报覆盖的分钟数。
					gpuCost = CalculateGPUUsageCostWithPolicy(chargeableGPUUsage, nodeModelPriceIndex, nodePriceOverride, priceIndex, s.cfg.DefaultPricePerMinute) * intervalMinutes
				}
			}
			// 按字符边界截断：按字节截断会切开中文等多字节字符，PostgreSQL 拒绝写入非法 UTF-8。
			proc.Command = sanitizeProcessCommand(cmdRaw)
			cpuCost := (proc.CPUPercent / 100.0) * cpuPricePerCoreMinute * intervalMinutes
			cost := round4(gpuCost + cpuCost)
			if !nodePointsBillingEnabled {
				// 积分拦截关闭：保留使用记录，但不计入积分消耗。
				cost = 0
			} else if pointsBypassed {
				// SSH 豁免/临时账号放行时仅记录使用，不参与积分扣减和积分限速动作。
				cost = 0
			}

			// 如果既没有 GPU，也几乎不占 CPU，就不计费也不落库（避免噪声与膨胀）
			if len(proc.GPUUsage) == 0 && proc.CPUPercent < 1.0 {
				continue
			}
			// usage_records 归集到计费账号，便于按“中心账号”对账/查询
			procForStore := proc
			procForStore.Username = billingUsername
			if err := s.store.InsertUsageRecordTx(ctx, tx, data.NodeID, localUsername, reportTS, intervalSeconds, procForStore, cost); err != nil {
				return err
			}
			billedLocalUsers[localUsername] = struct{}{}
			usageRecords++
			costTotal += cost
			cpuPercentSum += proc.CPUPercent
			memoryMBSum += proc.MemoryMB
			if len(proc.GPUUsage) > 0 {
				gpuProcCount++
			} else {
				cpuProcCount++
			}

			if !pointsBypassed {
				b := billingAggs[billingUsername]
				if b == nil {
					b = &billingAgg{locals: make(map[string]struct{})}
					billingAggs[billingUsername] = b
				}
				b.cost += cost
				b.locals[localUsername] = struct{}{}
			}
		}
		if len(miningEvidenceByUser) > 0 {
			relatedUsers := make([]string, 0, len(miningEvidenceByUser))
			summary := make([]string, 0, len(miningEvidenceByUser))
			detailsUsers := make([]map[string]any, 0, len(miningEvidenceByUser))
			for username, hits := range miningEvidenceByUser {
				relatedUsers = append(relatedUsers, username)
				summary = append(summary, fmt.Sprintf("%s(%d 进程)", username, len(hits)))
				detailsUsers = append(detailsUsers, map[string]any{
					"username":         username,
					"suspicious_count": len(hits),
					"samples":          hits,
				})
			}
			sort.Strings(relatedUsers)
			sort.Strings(summary)
			sort.Slice(detailsUsers, func(i, j int) bool {
				li := strings.TrimSpace(fmt.Sprintf("%v", detailsUsers[i]["username"]))
				lj := strings.TrimSpace(fmt.Sprintf("%v", detailsUsers[j]["username"]))
				return li < lj
			})
			reason := "检测到疑似挖矿进程特征：" + strings.Join(summary, "，")
			if _, err := s.store.InsertNodeSecurityEventTx(
				ctx,
				tx,
				data.ReportID,
				data.NodeID,
				"suspected_mining",
				"critical",
				reason,
				relatedUsers,
				map[string]any{
					"node_id":               data.NodeID,
					"report_ts":             formatRFC3339InBeijing(reportTS),
					"related_usernames":     relatedUsers,
					"judgement":             "疑似挖矿",
					"suspicious_user_count": len(relatedUsers),
					"users":                 detailsUsers,
					"security_signal_input": "process.command",
				},
				2*time.Minute,
			); err != nil {
				return err
			}
		}

		if !replay && !nodePointsBillingEnabled {
			reportedLocals := make([]string, 0, len(data.LocalUsers))
			for _, u := range data.LocalUsers {
				reportedLocals = append(reportedLocals, u.LocalUsername)
			}
			actions = append(actions, s.queuePointsInterceptDisabledResets(
				data.NodeID,
				reportedLocals,
				nodeManualCPULimits,
				nodeManualMemoryLimits,
				nodeManualGPUVisibility,
				"节点上报收敛",
			)...)
		}

		// 节点总体 CPU 高负载告警与安全信号描述的是节点“当前”状态，补报不再记录。
		if !replay {
			// 节点总体 CPU 高负载告警（默认阈值 95%）：用于追踪疑似恶意账号并形成审计日志。
			type userCPUStat struct {
				username   string
				cpuPercent float64
			}
			cpuByUser := map[string]float64{}
			for _, proc := range data.Users {
				user := strings.TrimSpace(proc.Username)
				if user == "" {
					continue
				}
				cpuByUser[user] += proc.CPUPercent
			}
			topUsers := make([]userCPUStat, 0, len(cpuByUser))
			for user, sum := range cpuByUser {
				topUsers = append(topUsers, userCPUStat{username: user, cpuPercent: round4(sum)})
			}
			sort.Slice(topUsers, func(i, j int) bool {
				if topUsers[i].cpuPercent == topUsers[j].cpuPercent {
					return topUsers[i].username < topUsers[j].username
				}
				return topUsers[i].cpuPercent > topUsers[j].cpuPercent
			})
			topN := 10
			if len(topUsers) < topN {
				topN = len(topUsers)
			}
			topPayload := make([]map[string]any, 0, topN)
			relatedUsers := make([]string, 0, topN)
			for i := 0; i < topN; i++ {
				topPayload = append(topPayload, map[string]any{
					"username":    topUsers[i].username,
					"cpu_percent": topUsers[i].cpuPercent,
				})
				relatedUsers = append(relatedUsers, topUsers[i].username)
			}
			nodeCPUCount := data.CPUCount
			if nodeCPUCount <= 0 {
				nodeCPUCount = 1
			}
			totalCPUPercent := float64(nodeCPUCount) * 100.0
			usageRatio := 0.0
			if totalCPUPercent > 0 {
				usageRatio = cpuPercentSum / totalCPUPercent
			}
			if usageRatio >= 0.95 {
				reason := fmt.Sprintf("节点 CPU 总负载 %.2f%%（阈值 95%%）", usageRatio*100.0)
				_, err := s.store.InsertNodeSecurityEventTx(
					ctx,
					tx,
					data.ReportID,
					data.NodeID,
					"high_cpu_load",
					"warning",
					reason,
					relatedUsers,
					map[string]any{
						"node_id":                data.NodeID,
						"report_ts":              formatRFC3339InBeijing(reportTS),
						"cpu_percent_sum":        round4(cpuPercentSum),
						"node_cpu_count":         nodeCPUCount,
						"threshold_percent":      95.0,
						"node_capacity_percent":  round4(totalCPUPercent),
						"usage_ratio_percent":    round4(usageRatio * 100.0),
						"top_user_cpu_breakdown": topPayload,
					},
					5*time.Minute,
				)
				if err != nil {
					return err
				}
			}
			if err := s.recordNodeSecuritySignalsTx(ctx, tx, data, reportTS); err != nil {
				return err
			}
		}

		for billingUsername, b := range billingAggs {
			if !nodePointsBillingEnabled {
				// 积分拦截关闭时：不扣减积分，也不触发欠费状态动作。
				continue
			}
			res, err := s.store.DeductBalanceOnNodeTx(ctx, tx, billingUsername, data.NodeID, b.cost, now, s.cfg)
			if err != nil {
				return err
			}
			if replay {
				// 补报只扣积分；限速/欠费动作由下一次实时上报按最新余额生成。
				continue
			}
			// 本节点上的可用积分 = 通用可用积分（月度 + 结转 + 充值）+ 本节点专属积分。
			effectiveBalance := res.NodeEffectiveBalance
			prevOverdraftExceeded := isOverdraftExceeded(res.PrevNodeEffectiveBalance, monthlyCfg.MaxOverdraftLimit)
			nowOverdraftExceeded := isOverdraftExceeded(effectiveBalance, monthlyCfg.MaxOverdraftLimit)
			nodeStatus, prevNodeStatus := res.User.Status, res.PrevStatus
			if res.NodeEffectiveBalance != res.EffectiveBalance || res.PrevNodeEffectiveBalance != res.PrevEffectiveBalance {
				nodeStatus = StatusForBalance(res.NodeEffectiveBalance, s.cfg.WarningThreshold, s.cfg.LimitedThreshold)
				prevNodeStatus = StatusForBalance(res.PrevNodeEffectiveBalance, s.cfg.WarningThreshold, s.cfg.LimitedThreshold)
			}

			// 注意：扣费与余额状态以“计费账号”为准；但下发动作必须针对“节点本地账号”，否则 Agent 无法生效。
			for localUsername := range b.locals {
				uLocal := res.User
				uLocal.Username = localUsername
				uLocal.Balance = effectiveBalance
				uLocal.Status = nodeStatus
				actions = append(actions, DecideActions(prevNodeStatus, uLocal, s.cfg.WarningThreshold, s.cfg.LimitedThreshold, monthlyCfg.MaxOverdraftLimit)...)
				gpuReason := fmt.Sprintf("余额 %.2f 未超过欠费阈值 %.2f，恢复 GPU 可见性", effectiveBalance, killAllProcessBalanceThreshold(monthlyCfg.MaxOverdraftLimit))
				if nowOverdraftExceeded {
					gpuReason = fmt.Sprintf("余额 %.2f 已超过欠费上限 %.2f（欠费阈值 %.2f），加入欠费 GPU 限制组并隐藏 GPU", effectiveBalance, normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit), killAllProcessBalanceThreshold(monthlyCfg.MaxOverdraftLimit))
				}
				if gpuAction, ok := s.nextGPUAccessAction(data.NodeID, localUsername, nowOverdraftExceeded, gpuReason, forceRuntimeSync); ok {
					actions = append(actions, gpuAction)
				}
				if manualGPU, hasManualGPU := nodeManualGPUVisibility[localUsername]; hasManualGPU && hasManualGPUVisibilityPolicy(manualGPU) {
					if gpuVisAction, ok := s.nextGPUVisibilityAction(
						data.NodeID,
						localUsername,
						manualGPU.GPUIndices,
						manualGPU.DenyAll,
						manualGPUVisibilityReason(manualGPU),
						true,
					); ok {
						actions = append(actions, gpuVisAction)
					}
				} else if forceRuntimeSync {
					reason := "agent 会话重建后清理旧 GPU 可见限制缓存"
					if !nowOverdraftExceeded {
						reason = "agent 会话重建后恢复 GPU 全可见"
					}
					if gpuVisAction, ok := s.nextGPUVisibilityAction(data.NodeID, localUsername, nil, false, reason, true); ok {
						actions = append(actions, gpuVisAction)
					}
				}
				targetMemoryGB := 0.0
				memoryReason := fmt.Sprintf(
					"余额 %.2f 未超过每月欠费上限 %.2f，解除内存限额",
					effectiveBalance,
					normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit),
				)
				if nowOverdraftExceeded && nodeOverdraftMemoryLimitGB > 0 {
					targetMemoryGB = nodeOverdraftMemoryLimitGB
					memoryReason = fmt.Sprintf(
						"余额 %.2f 已超过每月欠费上限 %.2f，内存上限设为 %.2f GB",
						effectiveBalance,
						normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit),
						targetMemoryGB,
					)
				}
				if manual, hasManual := nodeManualMemoryLimits[localUsername]; hasManual {
					targetMemoryGB = manual.MemoryLimitGB
					memoryReason = manualMemoryLimitReason(manual)
				}
				forceMemorySync := forceRuntimeSync
				if memoryAction, ok := s.nextMemoryLimitAction(data.NodeID, localUsername, targetMemoryGB, memoryReason, forceMemorySync); ok {
					actions = append(actions, memoryAction)
				}

				if s.cfg.EnableCPUControl {
					if manual, hasManual := nodeManualCPULimits[localUsername]; hasManual {
						if quotaAction, ok := s.nextCPUQuotaAction(
							data.NodeID,
							localUsername,
							manual.CPUQuotaPercent,
							manualCPUQuotaReason(manual),
							forceRuntimeSync,
						); ok {
							actions = append(actions, quotaAction)
						}
					} else {
						switch {
						case nowOverdraftExceeded:
							if quotaAction, ok := s.nextCPUQuotaAction(
								data.NodeID,
								localUsername,
								nodeBlockedCPUQuota,
								fmt.Sprintf("余额 %.2f 已超过每月欠费上限 %.2f，按节点策略执行欠费强限速（%.2f%%）", effectiveBalance, normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit), nodeBlockedCPUQuota),
								forceRuntimeSync,
							); ok {
								actions = append(actions, quotaAction)
							}
						case effectiveBalance <= nodeThrottleThreshold:
							if quotaAction, ok := s.nextCPUQuotaAction(
								data.NodeID,
								localUsername,
								nodeLimitedCPUQuota,
								fmt.Sprintf("余额 %.2f<=阈值 %.2f，按节点策略执行限速（%.2f%%）", effectiveBalance, nodeThrottleThreshold, nodeLimitedCPUQuota),
								forceRuntimeSync,
							); ok {
								actions = append(actions, quotaAction)
							}
						default:
							if quotaAction, ok := s.nextCPUQuotaAction(data.NodeID, localUsername, 0, "余额已恢复，解除 CPU 限制", forceRuntimeSync); ok {
								actions = append(actions, quotaAction)
							}
						}
					}
				}
				if nowOverdraftExceeded && !prevOverdraftExceeded {
					actions = append(actions, Action{
						Type:     "kill_all_processes",
						Username: localUsername,
						Reason: fmt.Sprintf(
							"余额 %.2f 首次超过每月欠费上限 %.2f（阈值 %.2f），执行一次性清理全部进程",
							effectiveBalance,
							normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit),
							killAllProcessBalanceThreshold(monthlyCfg.MaxOverdraftLimit),
						),
					})
				}
			}
		}

		if replay {
			return nil
		}

		// 兜底同步：对“仅在线 SSH、当前无计费进程”的账号，也按实时余额下发 GPU/CPU 限制动作。
		// 避免出现“积分已负值但状态/限速未及时更新”的窗口期。
		type balanceSnapshot struct {
			storedStatus     string
			effectiveBalance float64
		}
		balanceByBilling := make(map[string]balanceSnapshot)
		loadBalance := func(billingUsername string) (balanceSnapshot, error) {
			if v, ok := balanceByBilling[billingUsername]; ok {
				return v, nil
			}
			u, err := s.store.GetUserTx(ctx, tx, billingUsername)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					v := balanceSnapshot{storedStatus: "normal", effectiveBalance: s.cfg.DefaultBalance}
					balanceByBilling[billingUsername] = v
					return v, nil
				}
				return balanceSnapshot{}, err
			}
			nodeExclusive, err := s.store.GetNodeExclusiveBalanceTx(ctx, tx, billingUsername, data.NodeID)
			if err != nil {
				return balanceSnapshot{}, err
			}
			v := balanceSnapshot{
				storedStatus:     u.Status,
				effectiveBalance: round4(u.UsableBalance() + nodeExclusive),
			}
			balanceByBilling[billingUsername] = v
			return v, nil
		}
		syncedRuntimeUsers := make(map[string]struct{}, len(billedLocalUsers)+len(data.SSHUsers)+len(data.LocalUsers))
		for localUsername := range billedLocalUsers {
			syncedRuntimeUsers[localUsername] = struct{}{}
		}
		regularAccounts := reportedRegularAccounts(data.LocalUsers)
		syncRuntimeUserState := func(localUsername string, reasonPrefix string, allowUnmappedFallback bool) error {
			localUsername = strings.TrimSpace(localUsername)
			if localUsername == "" || isNodeSystemAccount(localUsername, regularAccounts) {
				// root 与系统账号不参与积分余额驱动的限速/欠费动作。
				return nil
			}
			pointsBypassed, err := isPointsBypassLocal(localUsername)
			if err != nil {
				return err
			}
			if pointsBypassed {
				// 豁免/临时账号不参与积分余额驱动的限速/欠费动作。
				return nil
			}
			if _, alreadyHandled := syncedRuntimeUsers[localUsername]; alreadyHandled {
				return nil
			}
			syncedRuntimeUsers[localUsername] = struct{}{}

			billingUsername, ok := resolveCache[localUsername]
			if !ok {
				_, hasManualCPU := nodeManualCPULimits[localUsername]
				_, hasManualMemory := nodeManualMemoryLimits[localUsername]
				manualGPU, hasManualGPU := nodeManualGPUVisibility[localUsername]
				hasManualAny := hasManualCPU || hasManualMemory || (hasManualGPU && hasManualGPUVisibilityPolicy(manualGPU))
				mapped, found, err := s.store.ResolveBillingUsernameTx(ctx, tx, data.NodeID, localUsername)
				if err != nil {
					return err
				}
				if found && strings.TrimSpace(mapped) != "" {
					billingUsername = mapped
				} else if allowUnmappedFallback || hasManualAny {
					billingUsername = localUsername
				} else {
					resolveCache[localUsername] = ""
					return nil
				}
				resolveCache[localUsername] = billingUsername
			}
			if billingUsername == "" {
				return nil
			}

			bal, err := loadBalance(billingUsername)
			if err != nil {
				return err
			}
			overdraftExceeded := isOverdraftExceeded(bal.effectiveBalance, monthlyCfg.MaxOverdraftLimit)
			gpuBlocked := overdraftExceeded
			gpuReason := fmt.Sprintf("%s：余额 %.2f 未超过欠费阈值 %.2f，恢复 GPU 可见性", reasonPrefix, bal.effectiveBalance, killAllProcessBalanceThreshold(monthlyCfg.MaxOverdraftLimit))
			if !nodePointsBillingEnabled {
				gpuBlocked = false
				gpuReason = reasonPrefix + "：节点积分拦截关闭，恢复 GPU 可见性"
			} else if overdraftExceeded {
				gpuReason = fmt.Sprintf("%s：余额 %.2f 已超过每月欠费上限 %.2f（阈值 %.2f），加入欠费 GPU 限制组并隐藏 GPU", reasonPrefix, bal.effectiveBalance, normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit), killAllProcessBalanceThreshold(monthlyCfg.MaxOverdraftLimit))
			}
			if action, ok := s.nextGPUAccessAction(data.NodeID, localUsername, gpuBlocked, gpuReason, forceRuntimeSync); ok {
				actions = append(actions, action)
			}
			if manualGPU, hasManualGPU := nodeManualGPUVisibility[localUsername]; hasManualGPU && hasManualGPUVisibilityPolicy(manualGPU) {
				if gpuVisAction, ok := s.nextGPUVisibilityAction(
					data.NodeID,
					localUsername,
					manualGPU.GPUIndices,
					manualGPU.DenyAll,
					manualGPUVisibilityReason(manualGPU),
					true,
				); ok {
					actions = append(actions, gpuVisAction)
				}
			} else if !nodePointsBillingEnabled || forceRuntimeSync {
				reason := reasonPrefix + "：节点积分拦截关闭，恢复 GPU 全可见"
				if nodePointsBillingEnabled {
					if gpuBlocked {
						reason = reasonPrefix + "：agent 会话重建后清理旧 GPU 可见限制缓存"
					} else {
						reason = reasonPrefix + "：agent 会话重建后恢复 GPU 全可见"
					}
				}
				if action, ok := s.nextGPUVisibilityAction(data.NodeID, localUsername, nil, false, reason, forceRuntimeSync); ok {
					actions = append(actions, action)
				}
			}
			targetMemoryGB := 0.0
			memoryReason := reasonPrefix + "：节点积分拦截关闭，解除内存限额"
			if !nodePointsBillingEnabled {
				targetMemoryGB = 0
			} else if overdraftExceeded && nodeOverdraftMemoryLimitGB > 0 {
				targetMemoryGB = nodeOverdraftMemoryLimitGB
				memoryReason = fmt.Sprintf(
					"%s：余额 %.2f 已超过每月欠费上限 %.2f，内存上限设为 %.2f GB",
					reasonPrefix,
					bal.effectiveBalance,
					normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit),
					targetMemoryGB,
				)
			} else {
				memoryReason = fmt.Sprintf(
					"%s：余额 %.2f 未超过每月欠费上限 %.2f，解除内存限额",
					reasonPrefix,
					bal.effectiveBalance,
					normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit),
				)
			}
			if manual, hasManual := nodeManualMemoryLimits[localUsername]; hasManual {
				targetMemoryGB = manual.MemoryLimitGB
				memoryReason = manualMemoryLimitReason(manual)
			}
			forceMemorySync := forceRuntimeSync
			if memoryAction, ok := s.nextMemoryLimitAction(data.NodeID, localUsername, targetMemoryGB, memoryReason, forceMemorySync); ok {
				actions = append(actions, memoryAction)
			}

			if s.cfg.EnableCPUControl {
				if manual, hasManual := nodeManualCPULimits[localUsername]; hasManual {
					if quotaAction, ok := s.nextCPUQuotaAction(
						data.NodeID,
						localUsername,
						manual.CPUQuotaPercent,
						manualCPUQuotaReason(manual),
						forceRuntimeSync,
					); ok {
						actions = append(actions, quotaAction)
					}
				} else {
					targetQuota := 0.0
					quotaReason := reasonPrefix + "：状态正常，解除 CPU 限制"
					switch {
					case !nodePointsBillingEnabled:
						targetQuota = 0
						quotaReason = reasonPrefix + "：节点积分拦截关闭，解除 CPU 限制"
					case overdraftExceeded:
						targetQuota = nodeBlockedCPUQuota
						quotaReason = fmt.Sprintf("%s：余额 %.2f 已超过每月欠费上限 %.2f，执行欠费强限速（%.2f%%）", reasonPrefix, bal.effectiveBalance, normalizeMonthlyMaxOverdraftLimit(monthlyCfg.MaxOverdraftLimit), nodeBlockedCPUQuota)
					case bal.effectiveBalance <= nodeThrottleThreshold:
						targetQuota = nodeLimitedCPUQuota
						quotaReason = fmt.Sprintf("%s：余额 %.2f<=阈值 %.2f，执行限速（%.2f%%）", reasonPrefix, bal.effectiveBalance, nodeThrottleThreshold, nodeLimitedCPUQuota)
					}
					if quotaAction, ok := s.nextCPUQuotaAction(data.NodeID, localUsername, targetQuota, quotaReason, forceRuntimeSync); ok {
						actions = append(actions, quotaAction)
					}
				}
			}
			return nil
		}
		for _, sshUser := range data.SSHUsers {
			if err := syncRuntimeUserState(sshUser, "SSH 在线账号余额同步", true); err != nil {
				return err
			}
		}
		for _, localUser := range data.LocalUsers {
			if err := syncRuntimeUserState(localUser.LocalUsername, "节点本地账号上报同步", false); err != nil {
				return err
			}
		}
		registeredLocals, err := s.store.ListRegisteredLocalUsersByNodeTx(ctx, tx, data.NodeID, 200000)
		if err != nil {
			return err
		}
		for _, localUsername := range registeredLocals {
			if err := syncRuntimeUserState(localUsername, "节点绑定账号余额同步", false); err != nil {
				return err
			}
		}

		// 更新节点状态（用于运维查看在线/上报情况）
		if err := s.store.UpsertNodeRuntimeSnapshotTx(
			ctx,
			tx,
			data.ReportID,
			data.NodeID,
			reportTS,
			round4(cpuPercentSum),
			round4(memoryMBSum),
			gpuProcCount,
			cpuProcCount,
			data.SSHUsers,
			round4(costTotal),
		); err != nil {
			return err
		}

		if err := s.store.UpsertNodeStatusTx(
			ctx,
			tx,
			data.NodeID,
			now,
			data.ReportID,
			reportTS,
			intervalSeconds,
			data.CPUModel,
			data.CPUCount,
			data.GPUModel,
			data.GPUCount,
			data.OSVersion,
			data.KernelVersion,
			data.AgentVersion,
			data.NodeIP,
			data.NodeMAC,
			data.DiskTotalGB,
			data.DiskUsedGB,
			data.HomeTotalGB,
			data.HomeUsedGB,
			data.MntTotalGB,
			data.MntUsedGB,
			data.NetRxBytes,
			data.NetTxBytes,
			gpuProcCount,
			cpuProcCount,
			usageRecords,
			len(data.SSHUsers),
			data.DiskQuotaInstalled,
			data.DiskQuotaMounts,
			systemServicesCheckedAt,
			data.SystemServices,
			round4(costTotal),
		); err != nil {
			return err
		}
		if err := s.store.UpsertNodeMonitorStatusTx(ctx, tx, data, reportTS); err != nil {
			return err
		}
		previousLocalUsers, err := s.store.ListNodeLocalUsernamesByNodeTx(ctx, tx, data.NodeID, 100000)
		if err != nil {
			return err
		}
		if err := s.store.ReplaceNodeLocalUsersTx(ctx, tx, data.NodeID, data.LocalUsers); err != nil {
			return err
		}
		if err := s.store.ReplaceNodeUserDiskQuotasTx(ctx, tx, data.NodeID, data.UserDiskQuotas); err != nil {
			return err
		}
		if !skipMissingUserCleanup && len(data.LocalUsers) > 0 {
			cleanupMappings, cleanupCPULimits, cleanupMemoryLimits, cleanupGPUVisibility, err = s.store.CleanupMissingNodeReportedUsersTx(
				ctx,
				tx,
				data.NodeID,
				previousLocalUsers,
				data.LocalUsers,
			)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if !replay {
			s.restoreNodeRuntimePolicyState(runtimeSnapshot)
		}
		return nil, err
	}
	if replay {
		s.metr.observeReplay(duplicate, usageRecords)
		return nil, nil
	}
	s.noteAgentSession(data.NodeID, data.AgentSessionID)
	if sessionChanged {
		log.Printf(
			"检测到节点 agent 会话变化：node=%s previous_session=%s current_session=%s；已清空 controller 运行态策略缓存并按本轮 metrics 重新下发",
			strings.TrimSpace(data.NodeID),
			previousSessionID,
			strings.TrimSpace(data.AgentSessionID),
		)
	} else if skipMissingUserCleanup {
		log.Printf(
			"首次观测到节点 agent 会话：node=%s current_session=%s；该节点仍有旧运行态策略缓存，已清空并按本轮 metrics 重新下发",
			strings.TrimSpace(data.NodeID),
			strings.TrimSpace(data.AgentSessionID),
		)
	}
	if cleanupMappings > 0 || cleanupCPULimits > 0 || cleanupMemoryLimits > 0 || cleanupGPUVisibility > 0 {
		log.Printf(
			"节点删除账号后自动同步 node=%s mappings=%d cpu_limits=%d memory_limits=%d gpu_visibility=%d",
			data.NodeID,
			cleanupMappings,
			cleanupCPULimits,
			cleanupMemoryLimits,
			cleanupGPUVisibility,
		)
	}
	if skipMissingUserCleanup {
		log.Printf(
			"检测到节点 agent 重装/会话切换，已跳过本轮缺失本地用户清理：node=%s reported_local_users=%d",
			data.NodeID,
			len(data.LocalUsers),
		)
	}
	if duplicate {
		pending := s.popNodeActions(data.NodeID)
		s.metr.observeReport(now, true, 0, pending)
		return pending, nil
	}
	actions = append(actions, s.popNodeActions(data.NodeID)...)
	s.metr.observeReport(now, false, usageRecords, actions)
	return actions, nil
}

func detectMiningIndicators(command string) []string {
	cmd := strings.ToLower(strings.TrimSpace(command))
	if cmd == "" {
		return nil
	}
	rules := []struct {
		Needle string
		Label  string
	}{
		{Needle: "xmrig", Label: "命中 xmrig 特征"},
		{Needle: "cpuminer", Label: "命中 cpuminer 特征"},
		{Needle: "minerd", Label: "命中 minerd 特征"},
		{Needle: "ethminer", Label: "命中 ethminer 特征"},
		{Needle: "phoenixminer", Label: "命中 phoenixminer 特征"},
		{Needle: "lolminer", Label: "命中 lolminer 特征"},
		{Needle: "nbminer", Label: "命中 nbminer 特征"},
		{Needle: "gminer", Label: "命中 gminer 特征"},
		{Needle: "teamredminer", Label: "命中 teamredminer 特征"},
		{Needle: "nanominer", Label: "命中 nanominer 特征"},
		{Needle: "t-rex", Label: "命中 t-rex 特征"},
		{Needle: "stratum+tcp", Label: "命中 stratum 协议特征"},
		{Needle: "stratum://", Label: "命中 stratum 协议特征"},
		{Needle: "nicehash", Label: "命中 nicehash 特征"},
		{Needle: "randomx", Label: "命中 randomx 挖矿算法特征"},
		{Needle: "ethash", Label: "命中 ethash 挖矿算法特征"},
		{Needle: "kawpow", Label: "命中 kawpow 挖矿算法特征"},
		{Needle: "cryptonight", Label: "命中 cryptonight 挖矿算法特征"},
	}
	set := map[string]struct{}{}
	out := make([]string, 0, 4)
	for _, rule := range rules {
		if !strings.Contains(cmd, rule.Needle) {
			continue
		}
		if _, ok := set[rule.Label]; ok {
			continue
		}
		set[rule.Label] = struct{}{}
		out = append(out, rule.Label)
	}
	sort.Strings(out)
	return out
}

func (s *Server) recordNodeSecuritySignalsTx(ctx context.Context, tx *sql.Tx, data MetricsData, reportTS time.Time) error {
	const sshFailThreshold5m = 20
	const signalClearHold = 10 * time.Minute
	// 跨控制器实例/重启兜底：同类安全信号在冷却期内不重复落库，避免“历史信号反复播报”。
	const signalDBCooldown = 30 * time.Minute
	if sig := data.SecuritySignals; sig != nil {
		sshFailedSpikeActive := sig.SSHFailedCount5m > sshFailThreshold5m
		if sshFailedSpikeActive && s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_failed_login_spike", true, reportTS, signalClearHold) {
			reason := fmt.Sprintf("5 分钟内 SSH 失败登录 %d 次（阈值 %d 次）", sig.SSHFailedCount5m, sshFailThreshold5m)
			if _, err := s.store.InsertNodeSecurityEventTx(
				ctx,
				tx,
				data.ReportID,
				data.NodeID,
				"ssh_failed_login_spike",
				"critical",
				reason,
				sig.SSHFailedUsernames,
				map[string]any{
					"node_id":               data.NodeID,
					"report_ts":             formatRFC3339InBeijing(reportTS),
					"window_minutes":        5,
					"failed_count":          sig.SSHFailedCount5m,
					"threshold":             sshFailThreshold5m,
					"failed_source_ips":     sig.SSHFailedSourceIPs,
					"failed_usernames":      sig.SSHFailedUsernames,
					"judgement":             "恶意登录失败峰值",
					"security_signal_input": "agent.security_signals",
				},
				signalDBCooldown,
			); err != nil {
				return err
			}
		}
		if !sshFailedSpikeActive {
			s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_failed_login_spike", false, reportTS, signalClearHold)
		}

		sshBruteforceActive := sig.SSHBruteforceDetected
		if sshBruteforceActive && s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_bruteforce", true, reportTS, signalClearHold) {
			reason := "检测到 SSH 爆破行为"
			if len(sig.SSHBruteforceSources) > 0 {
				reason = fmt.Sprintf("检测到 SSH 爆破行为：来源 %s", strings.Join(sig.SSHBruteforceSources, ", "))
			}
			if _, err := s.store.InsertNodeSecurityEventTx(
				ctx,
				tx,
				data.ReportID,
				data.NodeID,
				"ssh_bruteforce",
				"critical",
				reason,
				sig.SSHFailedUsernames,
				map[string]any{
					"node_id":               data.NodeID,
					"report_ts":             formatRFC3339InBeijing(reportTS),
					"window_minutes":        5,
					"bruteforce_sources":    sig.SSHBruteforceSources,
					"failed_count":          sig.SSHFailedCount5m,
					"failed_source_ips":     sig.SSHFailedSourceIPs,
					"failed_usernames":      sig.SSHFailedUsernames,
					"judgement":             "SSH 爆破",
					"security_signal_input": "agent.security_signals",
				},
				signalDBCooldown,
			); err != nil {
				return err
			}
		}
		if !sshBruteforceActive {
			s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_bruteforce", false, reportTS, signalClearHold)
		}

		portScanActive := sig.PortScanDetected
		if portScanActive && s.shouldEmitSecuritySignalEvent(data.NodeID, "abnormal_port_scan", true, reportTS, signalClearHold) {
			reason := "检测到异常端口扫描"
			if len(sig.PortScanSources) > 0 {
				reason = fmt.Sprintf("检测到异常端口扫描：来源 %s", strings.Join(sig.PortScanSources, ", "))
			}
			if _, err := s.store.InsertNodeSecurityEventTx(
				ctx,
				tx,
				data.ReportID,
				data.NodeID,
				"abnormal_port_scan",
				"critical",
				reason,
				nil,
				map[string]any{
					"node_id":               data.NodeID,
					"report_ts":             formatRFC3339InBeijing(reportTS),
					"scan_sources":          sig.PortScanSources,
					"scan_target_ports":     sig.PortScanTargetPorts,
					"judgement":             "异常端口扫描",
					"security_signal_input": "agent.security_signals",
				},
				signalDBCooldown,
			); err != nil {
				return err
			}
		}
		if !portScanActive {
			s.shouldEmitSecuritySignalEvent(data.NodeID, "abnormal_port_scan", false, reportTS, signalClearHold)
		}
	} else {
		// agent 未上报安全信号时，按静默期尝试清理告警态，避免短暂缺失引起反复告警。
		s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_failed_login_spike", false, reportTS, signalClearHold)
		s.shouldEmitSecuritySignalEvent(data.NodeID, "ssh_bruteforce", false, reportTS, signalClearHold)
		s.shouldEmitSecuritySignalEvent(data.NodeID, "abnormal_port_scan", false, reportTS, signalClearHold)
	}

	// 磁盘满是一次性容量通知，不属于实时看板的持续告警。
	// 状态按节点/挂载点持久化：危险期只记录一次；低于 95% 且持续 30 分钟后才重新布防。
	const diskAlertRearmHold = 30 * time.Minute
	for _, m := range collectDiskMountUsages(data) {
		atRisk := m.UsedPercent >= 98.0 || m.FreeGB <= 1.0
		safeForRearm := m.UsedPercent < 95.0 && m.FreeGB > 1.0
		emit, err := s.store.AdvanceNodeDiskAlertStateTx(
			ctx, tx, data.NodeID, m.Name, atRisk, safeForRearm, reportTS, diskAlertRearmHold,
		)
		if err != nil {
			return err
		}
		if !emit {
			continue
		}
		homeHeavyUsers := []string(nil)
		if m.Name == "/home" {
			homeHeavyUsers = topHomeHeavyUsers(data.LocalUsers, 10)
		}
		reason := fmt.Sprintf("检测到磁盘打满风险：%s 使用率 %.2f%%（剩余 %.2fGB）", m.Name, m.UsedPercent, m.FreeGB)
		if _, err := s.store.InsertNodeSecurityEventTx(
			ctx,
			tx,
			data.ReportID,
			data.NodeID,
			"disk_full_risk",
			"critical",
			reason,
			nil,
			map[string]any{
				"node_id":      data.NodeID,
				"report_ts":    formatRFC3339InBeijing(reportTS),
				"mountpoint":   m.Name,
				"total_gb":     round4(m.TotalGB),
				"used_gb":      round4(m.UsedGB),
				"free_gb":      round4(m.FreeGB),
				"used_percent": round4(m.UsedPercent),
				"risk_mounts": []map[string]any{{
					"name":         m.Name,
					"total_gb":     round4(m.TotalGB),
					"used_gb":      round4(m.UsedGB),
					"free_gb":      round4(m.FreeGB),
					"used_percent": round4(m.UsedPercent),
				}},
				"home_heavy_users":      homeHeavyUsers,
				"threshold_percent":     98.0,
				"threshold_free_gb":     1.0,
				"rearm_percent":         95.0,
				"rearm_hold_minutes":    30,
				"judgement":             "磁盘打满风险",
				"security_signal_input": "node_storage_usage",
			},
			0,
		); err != nil {
			return err
		}
	}
	return nil
}

type diskMountUsage struct {
	Name        string
	TotalGB     float64
	UsedGB      float64
	FreeGB      float64
	UsedPercent float64
}

func collectDiskMountUsages(data MetricsData) []diskMountUsage {
	checks := []struct {
		name  string
		total float64
		used  float64
	}{
		{name: "/", total: data.DiskTotalGB, used: data.DiskUsedGB},
		{name: "/home", total: data.HomeTotalGB, used: data.HomeUsedGB},
		{name: "/mnt", total: data.MntTotalGB, used: data.MntUsedGB},
	}
	out := make([]diskMountUsage, 0, len(checks))
	for _, x := range checks {
		if x.total <= 0 {
			continue
		}
		used := x.used
		if used < 0 {
			used = 0
		}
		if used > x.total {
			used = x.total
		}
		free := x.total - used
		if free < 0 {
			free = 0
		}
		usedPercent := 0.0
		if x.total > 0 {
			usedPercent = (used / x.total) * 100.0
		}
		out = append(out, diskMountUsage{
			Name:        x.name,
			TotalGB:     x.total,
			UsedGB:      used,
			FreeGB:      free,
			UsedPercent: usedPercent,
		})
	}
	return out
}

func topHomeHeavyUsers(localUsers []NodeLocalUser, limit int) []string {
	if limit <= 0 || len(localUsers) == 0 {
		return nil
	}
	type item struct {
		username string
		homeGB   float64
	}
	items := make([]item, 0, len(localUsers))
	for _, u := range localUsers {
		username := strings.TrimSpace(u.LocalUsername)
		if username == "" || u.HomeUsedGB <= 0 {
			continue
		}
		items = append(items, item{username: username, homeGB: u.HomeUsedGB})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].homeGB == items[j].homeGB {
			return items[i].username < items[j].username
		}
		return items[i].homeGB > items[j].homeGB
	})
	out := make([]string, 0, limit)
	seen := map[string]struct{}{}
	for _, x := range items {
		if len(out) >= limit {
			break
		}
		if _, ok := seen[x.username]; ok {
			continue
		}
		seen[x.username] = struct{}{}
		out = append(out, x.username)
	}
	return out
}

func parseTimeFlexible(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	// RFC3339
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	// YYYY-MM-DD（按北京时间 00:00:00）
	if t, err := time.ParseInLocation("2006-01-02", v, time.Local); err == nil {
		return t, nil
	}
	// 兼容常见：YYYY-MM-DD HH:MM:SS（按本地时间）
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", v, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid time: %s", v)
}

// PostgreSQL timestamp 的最高精度是微秒。使用“次日减 1 纳秒”会在参数编码时
// 被四舍五入为次日 00:00:00，从而把结束日期后的第一天错误纳入查询。
func endOfDateForPostgres(t time.Time) time.Time {
	return t.Add(24*time.Hour - time.Microsecond)
}

// maxStatsRangeDays 是统计接口允许的最大查询跨度（约 5 年）。
const maxStatsRangeDays = 5 * 366

func parseStatsRange(c *gin.Context, defaultDays int) (time.Time, time.Time, error) {
	now := nowInBeijing()
	from := now.AddDate(0, 0, -defaultDays)
	to := now
	if x := strings.TrimSpace(c.Query("from")); x != "" {
		t, err := parseTimeFlexible(x)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("from 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		from = t
	}
	if x := strings.TrimSpace(c.Query("to")); x != "" {
		t, err := parseTimeFlexible(x)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("to 时间格式不合法，建议 RFC3339 或 YYYY-MM-DD")
		}
		if len(x) == len("2006-01-02") {
			t = endOfDateForPostgres(t)
		}
		to = t
	}
	if from.After(now) {
		return time.Time{}, time.Time{}, fmt.Errorf("from 不能晚于今天")
	}
	if to.After(now) {
		to = now
	}
	if to.Before(from) {
		return time.Time{}, time.Time{}, fmt.Errorf("to 不能早于 from")
	}
	// 每日与月度统计会按区间逐日/逐月生成序列并与用户交叉联结，
	// 必须限制跨度，避免 from=0001-01-01 之类的请求生成海量行拖垮数据库与控制器。
	if to.Sub(from) > maxStatsRangeDays*24*time.Hour {
		return time.Time{}, time.Time{}, fmt.Errorf("统计区间不能超过 %d 天", maxStatsRangeDays)
	}
	return from, to, nil
}

func parseLimit(v string, def int, max int) int {
	n := def
	if x := strings.TrimSpace(v); x != "" {
		if y, err := strconv.Atoi(x); err == nil {
			n = y
		}
	}
	if n <= 0 {
		n = def
	}
	if n > max {
		n = max
	}
	return n
}

func parseOffset(v string, def int, max int) int {
	n := def
	if x := strings.TrimSpace(v); x != "" {
		if y, err := strconv.Atoi(x); err == nil {
			n = y
		}
	}
	if n < 0 {
		n = def
	}
	if n > max {
		n = max
	}
	return n
}

func (s *Server) maybeServeWeb(r *gin.Engine) {
	webDir := strings.TrimSpace(s.cfg.WebDir)
	if webDir == "" {
		candidates := []string{
			filepath.FromSlash("../web/dist"),
			filepath.FromSlash("web/dist"),
		}
		for _, p := range candidates {
			if dirExists(p) {
				webDir = p
				break
			}
		}
	}
	if webDir == "" || !dirExists(webDir) {
		return
	}
	if _, err := os.Stat(filepath.Join(webDir, "index.html")); err != nil {
		return
	}

	// 静态资源直出（index 交给 NoRoute）
	if dirExists(filepath.Join(webDir, "static")) {
		r.Static("/static", filepath.Join(webDir, "static"))
	}

	// 只在 /api 不匹配时回退到 index.html，避免覆盖 API。
	r.NoRoute(func(c *gin.Context) {
		if c.Request.Method != http.MethodGet {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		if strings.HasPrefix(c.Request.URL.Path, "/api/") || c.Request.URL.Path == "/api" {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}

		// 优先直出 dist 根目录下的静态文件（如 /logo.svg、/favicon.ico、/manifest.webmanifest）。
		// 否则浏览器请求图标会被回退到 index.html，导致标签页图标不生效。
		reqPath := strings.TrimPrefix(c.Request.URL.Path, "/")
		if reqPath != "" && !strings.Contains(reqPath, "..") {
			fp := filepath.Join(webDir, filepath.FromSlash(reqPath))
			if info, err := os.Stat(fp); err == nil && !info.IsDir() {
				c.File(fp)
				return
			}
		}

		c.File(filepath.Join(webDir, "index.html"))
	})
}

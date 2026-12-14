package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

// ---------- 内存实现的 userWorkspaceBackend ----------

type wsLedgerEntry struct {
	Username  string
	Scope     string
	NodeID    string
	Amount    float64
	Method    string
	Reason    string
	UpdatedBy string
}

// wsFakeBackend 模拟存储层：带 check / mutate / decide 回调的方法与 SQL 实现一样，
// 回调返回错误时不落任何修改。
type wsFakeBackend struct {
	mu         sync.Mutex
	mappings   []UserNodeAccount
	realNames  map[string]string
	studentIDs map[string]string
	advisors   map[string]string
	statuses   map[string]NodeStatus
	monitors   map[string]NodeMonitorStatus
	snapshots  map[string]NodeRuntimeSnapshot
	visibility map[string]*NodeUserGPUVisibility // key: node|local
	exclusive  map[string][]NodeExclusiveGPUAssignment
	infos      map[string]UserMappedNodeInfo // key: node|local
	settings   PlatformSettings
	notices    []NodeGPUNotice
	requests   []NodeGPURequest
	contacts   []NodePeerContact
	points     []PointsRequest
	accounts   map[string]bool
	general    map[string]float64
	nodeExcl   map[string]float64 // key: username|node
	ledger     []wsLedgerEntry
	refreshed  []string
	nextID     int64
}

var _ userWorkspaceBackend = (*wsFakeBackend)(nil)

func newWSFakeBackend() *wsFakeBackend {
	return &wsFakeBackend{
		realNames:  map[string]string{},
		studentIDs: map[string]string{},
		advisors:   map[string]string{},
		statuses:   map[string]NodeStatus{},
		monitors:   map[string]NodeMonitorStatus{},
		snapshots:  map[string]NodeRuntimeSnapshot{},
		visibility: map[string]*NodeUserGPUVisibility{},
		exclusive:  map[string][]NodeExclusiveGPUAssignment{},
		infos:      map[string]UserMappedNodeInfo{},
		accounts:   map[string]bool{},
		general:    map[string]float64{},
		nodeExcl:   map[string]float64{},
	}
}

func (f *wsFakeBackend) mapUser(nodeID, local, billing string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mappings = append(f.mappings, UserNodeAccount{NodeID: nodeID, LocalUsername: local, BillingUsername: billing})
	f.accounts[billing] = true
}

func (f *wsFakeBackend) unmapUser(nodeID, billing string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kept := f.mappings[:0]
	for _, m := range f.mappings {
		if m.NodeID == nodeID && m.BillingUsername == billing {
			continue
		}
		kept = append(kept, m)
	}
	f.mappings = kept
}

// addContactLocked 与 SQL 的 INSERT ... ON CONFLICT DO NOTHING 一致：同一对用户在同一节点上只保留最早的一行。
func (f *wsFakeBackend) addContactLocked(c NodePeerContact) {
	a, b, ok := canonicalPeerPair(c.UserA, c.UserB)
	if !ok || c.NodeID == "" {
		panic(fmt.Sprintf("不合法的互见记录：%+v", c))
	}
	for _, x := range f.contacts {
		if x.NodeID == c.NodeID && x.UserA == a && x.UserB == b {
			return
		}
	}
	c.UserA, c.UserB = a, b
	f.contacts = append(f.contacts, c)
}

// addContact 直接写入一条互见记录（相当于双方之前已有一条被接受的约卡请求）。
func (f *wsFakeBackend) addContact(nodeID, x, y string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addContactLocked(NodePeerContact{NodeID: nodeID, UserA: x, UserB: y})
}

func (f *wsFakeBackend) contactRows() []NodePeerContact {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]NodePeerContact(nil), f.contacts...)
}

func wsStringSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, v := range items {
		out[v] = true
	}
	return out
}

func (f *wsFakeBackend) ListUserNodeMappings(_ context.Context, username string) ([]UserNodeAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []UserNodeAccount{}
	for _, m := range f.mappings {
		if m.BillingUsername == username {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *wsFakeBackend) ListNodeMappedUsernames(_ context.Context, nodeIDs []string) (map[string][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := wsStringSet(nodeIDs)
	seen := map[string]bool{}
	out := map[string][]string{}
	for _, m := range f.mappings {
		key := m.NodeID + "|" + m.BillingUsername
		if !want[m.NodeID] || seen[key] {
			continue
		}
		seen[key] = true
		out[m.NodeID] = append(out[m.NodeID], m.BillingUsername)
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out, nil
}

func (f *wsFakeBackend) LookupRealNames(_ context.Context, usernames []string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for _, u := range usernames {
		if n := f.realNames[u]; n != "" {
			out[u] = n
		}
	}
	return out, nil
}

func (f *wsFakeBackend) LookupNodeStatus(_ context.Context, nodeID string) (NodeStatus, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.statuses[nodeID]
	return st, ok, nil
}

func (f *wsFakeBackend) GetNodeMonitorStatus(_ context.Context, nodeID string) (NodeMonitorStatus, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.monitors[nodeID]
	return m, ok, nil
}

func (f *wsFakeBackend) GetLatestNodeRuntimeSnapshot(_ context.Context, nodeID string) (NodeRuntimeSnapshot, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x, ok := f.snapshots[nodeID]
	return x, ok, nil
}

func (f *wsFakeBackend) GetNodeUserGPUVisibility(_ context.Context, nodeID string, localUsername string) (*NodeUserGPUVisibility, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.visibility[nodeID+"|"+localUsername]
	if !ok {
		return nil, false, nil
	}
	cp := *v
	return &cp, true, nil
}

func (f *wsFakeBackend) ListNodeExclusiveGPUAssignments(_ context.Context, nodeID string, _ int) ([]NodeExclusiveGPUAssignment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]NodeExclusiveGPUAssignment(nil), f.exclusive[nodeID]...), nil
}

func (f *wsFakeBackend) MappedNodeInfos(_ context.Context, rows []UserNodeAccount) ([]UserMappedNodeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]UserMappedNodeInfo, 0, len(rows))
	for _, r := range rows {
		info, ok := f.infos[r.NodeID+"|"+r.LocalUsername]
		if !ok {
			info = UserMappedNodeInfo{BillingEnabled: true}
		}
		info.NodeID = r.NodeID
		info.LocalUsername = r.LocalUsername
		out = append(out, info)
	}
	return out, nil
}

func (f *wsFakeBackend) GetPlatformSettings(_ context.Context) (PlatformSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, nil
}

func (f *wsFakeBackend) ListActiveNodeGPUNotices(_ context.Context, nodeIDs []string, now time.Time) ([]NodeGPUNotice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := wsStringSet(nodeIDs)
	out := []NodeGPUNotice{}
	for _, n := range f.notices {
		if want[n.NodeID] && n.Status == gpuNoticeStatusActive && n.ExpiresAt.After(now) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (f *wsFakeBackend) GetNodeGPUNotice(_ context.Context, id int64) (NodeGPUNotice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.notices {
		if n.ID == id {
			return n, nil
		}
	}
	return NodeGPUNotice{}, sql.ErrNoRows
}

func (f *wsFakeBackend) CreateNodeGPUNotice(_ context.Context, in NodeGPUNotice, now time.Time, check func(activeCount int) error) (NodeGPUNotice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	active := 0
	for _, n := range f.notices {
		if n.Username == in.Username && n.NodeID == in.NodeID && n.Status == gpuNoticeStatusActive && n.ExpiresAt.After(now) {
			active++
		}
	}
	if check != nil {
		if err := check(active); err != nil {
			return NodeGPUNotice{}, err
		}
	}
	f.nextID++
	in.ID = f.nextID
	in.Status = gpuNoticeStatusActive
	in.StartsAt, in.CreatedAt, in.UpdatedAt = now, now, now
	in.GPUIndices = decodeGPUIndicesJSON(encodeGPUIndicesJSON(in.GPUIndices))
	f.notices = append(f.notices, in)
	return in, nil
}

func (f *wsFakeBackend) UpdateNodeGPUNotice(_ context.Context, id int64, now time.Time, mutate func(cur *NodeGPUNotice) error) (NodeGPUNotice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.notices {
		if f.notices[i].ID != id {
			continue
		}
		cur := f.notices[i]
		cur.GPUIndices = append([]int(nil), cur.GPUIndices...)
		if err := mutate(&cur); err != nil {
			return NodeGPUNotice{}, err
		}
		f.notices[i].Status = cur.Status
		f.notices[i].ExpiresAt = cur.ExpiresAt
		f.notices[i].UpdatedAt = now
		return f.notices[i], nil
	}
	return NodeGPUNotice{}, sql.ErrNoRows
}

func (f *wsFakeBackend) ListNodeGPURequestsForUser(_ context.Context, username string, nodeIDs []string, limit int) ([]NodeGPURequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := wsStringSet(nodeIDs)
	out := []NodeGPURequest{}
	for _, r := range f.requests {
		if r.FromUsername == username || r.ToUsername == username || (r.ToUsername == "" && want[r.NodeID]) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *wsFakeBackend) CreateNodeGPURequest(_ context.Context, in NodeGPURequest, now time.Time, check func(recentCount int) error) (NodeGPURequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	recent := 0
	for _, r := range f.requests {
		if r.FromUsername == in.FromUsername && r.NodeID == in.NodeID && r.CreatedAt.After(now.Add(-gpuRequestRateWindow)) {
			recent++
		}
	}
	if check != nil {
		if err := check(recent); err != nil {
			return NodeGPURequest{}, err
		}
	}
	f.nextID++
	in.ID = f.nextID
	in.Status = gpuRequestStatusPending
	in.CreatedAt = now
	in.GPUIndices = decodeGPUIndicesJSON(encodeGPUIndicesJSON(in.GPUIndices))
	f.requests = append(f.requests, in)
	return in, nil
}

func (f *wsFakeBackend) UpdateNodeGPURequest(_ context.Context, id int64, now time.Time, mutate func(cur *NodeGPURequest) error) (NodeGPURequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.requests {
		if f.requests[i].ID != id {
			continue
		}
		cur := f.requests[i]
		prevStatus := cur.Status
		if err := mutate(&cur); err != nil {
			return NodeGPURequest{}, err
		}
		f.requests[i].Status = cur.Status
		f.requests[i].ReplyMessage = cur.ReplyMessage
		f.requests[i].RepliedBy = cur.RepliedBy
		f.requests[i].RepliedAt = cur.RepliedAt
		// 与 SQL 实现一致：变为 accepted 时在同一次操作里写入互见记录。
		if prevStatus != gpuRequestStatusAccepted {
			if contact, ok := gpuRequestPeerContact(f.requests[i]); ok {
				contact.RevealedAt = now
				f.addContactLocked(contact)
			}
		}
		return f.requests[i], nil
	}
	return NodeGPURequest{}, sql.ErrNoRows
}

func (f *wsFakeBackend) ListNodePeerContacts(_ context.Context, username string, nodeIDs []string) ([]NodePeerContact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := wsStringSet(nodeIDs)
	out := []NodePeerContact{}
	for _, c := range f.contacts {
		if want[c.NodeID] && (c.UserA == username || c.UserB == username) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *wsFakeBackend) HasNodePeerContact(_ context.Context, nodeID string, userA string, userB string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, b, ok := canonicalPeerPair(userA, userB)
	if !ok {
		return false, nil
	}
	for _, c := range f.contacts {
		if c.NodeID == nodeID && c.UserA == a && c.UserB == b {
			return true, nil
		}
	}
	return false, nil
}

func (f *wsFakeBackend) sortedPointsDesc() []PointsRequest {
	out := append([]PointsRequest(nil), f.points...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].RequestID > out[j].RequestID
	})
	return out
}

func (f *wsFakeBackend) ListPointsRequestsByUser(_ context.Context, username string, limit int) ([]PointsRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []PointsRequest{}
	for _, r := range f.sortedPointsDesc() {
		if r.Username == username {
			out = append(out, r)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *wsFakeBackend) CreatePointsRequest(_ context.Context, in PointsRequest, now time.Time, check func(pendingCount int) error) (PointsRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pending := 0
	for _, r := range f.points {
		if r.Username == in.Username && r.Status == pointsRequestStatusPending {
			pending++
		}
	}
	if check != nil {
		if err := check(pending); err != nil {
			return PointsRequest{}, err
		}
	}
	f.nextID++
	in.RequestID = f.nextID
	in.Status = pointsRequestStatusPending
	in.CreatedAt = now
	f.points = append(f.points, in)
	return in, nil
}

func (f *wsFakeBackend) ListPointsRequestsForReview(_ context.Context, status string, limit int) ([]PointsRequestReviewItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []PointsRequestReviewItem{}
	for _, r := range f.sortedPointsDesc() {
		if status != "all" && r.Status != status {
			continue
		}
		item := PointsRequestReviewItem{
			PointsRequest:         r,
			RealName:              f.realNames[r.Username],
			StudentID:             f.studentIDs[r.Username],
			Advisor:               f.advisors[r.Username],
			CurrentGeneralBalance: f.general[r.Username],
			AccountExists:         f.accounts[r.Username],
		}
		item.CurrentUsableBalance = item.CurrentGeneralBalance
		if r.PointsType == pointsRequestTypeNodeExclusive {
			item.CurrentNodeExclusiveBalance = f.nodeExcl[r.Username+"|"+r.NodeID]
		}
		out = append(out, item)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *wsFakeBackend) ReviewPointsRequest(_ context.Context, id int64, now time.Time, decide func(cur *PointsRequest) error, _ Config) (PointsRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.points {
		if f.points[i].RequestID != id {
			continue
		}
		cur := f.points[i]
		if err := decide(&cur); err != nil {
			return PointsRequest{}, err
		}
		var plan pointsRequestCreditPlan
		if cur.Status == pointsRequestStatusApproved {
			if !f.accounts[cur.Username] {
				return PointsRequest{}, errPointsRequestAccountMissing
			}
			var err error
			if plan, err = pointsRequestCreditPlanFor(cur); err != nil {
				return PointsRequest{}, err
			}
		}
		f.points[i] = cur
		if cur.Status == pointsRequestStatusApproved {
			if plan.Scope == pointsRequestTypeNodeExclusive {
				f.nodeExcl[cur.Username+"|"+plan.NodeID] += plan.Amount
			} else {
				f.general[cur.Username] += plan.Amount
			}
			f.ledger = append(f.ledger, wsLedgerEntry{
				Username: cur.Username, Scope: plan.Scope, NodeID: plan.NodeID, Amount: plan.Amount,
				Method: plan.Method, Reason: plan.Reason, UpdatedBy: cur.ReviewedBy,
			})
		}
		return cur, nil
	}
	return PointsRequest{}, sql.ErrNoRows
}

func (f *wsFakeBackend) RefreshLimitsAfterPointsCredit(_ context.Context, username string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshed = append(f.refreshed, username)
}

// ---------- 测试环境与 HTTP 辅助函数 ----------

const wsTestAdminToken = "ws-admin-token-value"

type wsTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *wsTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *wsTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type wsEnv struct {
	t      *testing.T
	s      *Server
	fb     *wsFakeBackend
	clock  *wsTestClock
	router *gin.Engine
}

func newWSEnv(t *testing.T) *wsEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := NewServer(Config{
		AdminToken:   wsTestAdminToken,
		AgentToken:   "ws-agent-token-value",
		SessionHours: 12,
		AuthSecret:   "ws-test-auth-secret-0123456789abcdef",
	}, nil)
	fb := newWSFakeBackend()
	clock := &wsTestClock{now: time.Date(2026, 12, 14, 10, 0, 0, 0, beijingLocation)}
	s.userWorkspaceStore = fb
	s.userWorkspaceClock = clock.Now
	return &wsEnv{t: t, s: s, fb: fb, clock: clock, router: wsTestRouter(s)}
}

// wsTestRouter 用测试头代替 authSession / authAdmin（二者需要数据库）。路由通过与 RouterWeb
// 相同的注册函数挂载，权限中间件也是同一套；真实中间件由 TestUserWorkspaceRoutesOnRealRouter 覆盖。
func wsTestRouter(s *Server) *gin.Engine {
	r := gin.New()
	auth := func(c *gin.Context) {
		user := strings.TrimSpace(c.GetHeader("X-Test-User"))
		role := strings.TrimSpace(c.GetHeader("X-Test-Role"))
		if user == "" || role == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		perms, err := strconv.ParseUint(strings.TrimSpace(c.GetHeader("X-Test-Perms")), 10, 32)
		if err != nil {
			perms = 0
		}
		c.Set("auth_user", user)
		c.Set("auth_role", role)
		c.Set("auth_perms", uint32(perms))
		c.Next()
	}
	api := r.Group("/api")
	user := api.Group("/user")
	user.Use(auth)
	s.registerUserWorkspaceRoutes(user)
	admin := api.Group("/admin")
	admin.Use(auth)
	s.registerAdminPointsRequestRoutes(admin)
	admin.GET("/navigation-gate", s.requireReviewOrPointsUsersPermission(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	return r
}

type wsCall struct {
	method string
	path   string
	body   any
	user   string
	role   string // 默认 user
	perms  uint32
	header map[string]string
}

func doWSCall(t *testing.T, h http.Handler, call wsCall) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch v := call.body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(v))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(call.method, call.path, reader)
	req.Header.Set("Content-Type", "application/json")
	if call.user != "" {
		role := call.role
		if role == "" {
			role = "user"
		}
		req.Header.Set("X-Test-User", call.user)
		req.Header.Set("X-Test-Role", role)
		req.Header.Set("X-Test-Perms", strconv.FormatUint(uint64(call.perms), 10))
	}
	for k, v := range call.header {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func (e *wsEnv) do(call wsCall) *httptest.ResponseRecorder {
	e.t.Helper()
	return doWSCall(e.t, e.router, call)
}

func wsDecode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是合法 JSON：%v，原文：%s", err, w.Body.String())
	}
	return out
}

// wsExpect 断言 HTTP 状态码；reason 非空时同时断言错误响应里的 reason 代码。
func wsExpect(t *testing.T, w *httptest.ResponseRecorder, code int, reason string) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("期望 HTTP %d，实际 %d：%s", code, w.Code, w.Body.String())
	}
	if reason != "" {
		body := wsDecode[map[string]any](t, w)
		if got, _ := body["reason"].(string); got != reason {
			t.Fatalf("期望 reason=%q，实际 %q：%s", reason, got, w.Body.String())
		}
	}
}

type wsNoticeResp struct {
	OK     bool          `json:"ok"`
	Notice NodeGPUNotice `json:"notice"`
}

type wsRequestResp struct {
	OK      bool           `json:"ok"`
	Request NodeGPURequest `json:"request"`
}

type wsRequestList struct {
	Items                []NodeGPURequest `json:"items"`
	PendingIncomingCount int              `json:"pending_incoming_count"`
}

type wsPointsResp struct {
	OK   bool          `json:"ok"`
	Item PointsRequest `json:"item"`
}

type wsLiveResp struct {
	Nodes       []UserLiveNode `json:"nodes"`
	GeneratedAt string         `json:"generated_at"`
}

// seedNode 建一个在线节点：gpus 块空闲 GPU，心跳与监控数据都是新鲜的。
func (e *wsEnv) seedNode(nodeID string, gpus int) {
	now := e.clock.Now()
	e.fb.mu.Lock()
	defer e.fb.mu.Unlock()
	e.fb.statuses[nodeID] = NodeStatus{
		NodeID: nodeID, LastSeenAt: now.Add(-30 * time.Second), IntervalSeconds: 60,
		CPUModel: "Xeon Gold", CPUCount: 64, GPUModel: "A100", GPUCount: gpus, PointsInterceptEnabled: true,
		DiskTotalGB: 1000, DiskUsedGB: 250, HomeTotalGB: 1000, HomeUsedGB: 250,
	}
	devs := make([]GPUDeviceStatus, 0, gpus)
	for i := 0; i < gpus; i++ {
		devs = append(devs, GPUDeviceStatus{Index: int32(i), Name: "A100", MemoryTotalMB: 81920, MemoryUsedMB: 10})
	}
	e.fb.monitors[nodeID] = NodeMonitorStatus{
		NodeID: nodeID, ReportTS: now.Add(-30 * time.Second), MonitorMetricsAvailable: true,
		HostMemoryTotalMB: 512000, HostMemoryUsedMB: 128000, GPUDevices: devs,
	}
}

func (e *wsEnv) createNotice(user, nodeID string, body map[string]any) NodeGPUNotice {
	e.t.Helper()
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/" + nodeID + "/gpu-notices", user: user, body: body})
	wsExpect(e.t, w, http.StatusOK, "")
	resp := wsDecode[wsNoticeResp](e.t, w)
	if !resp.OK || resp.Notice.ID <= 0 {
		e.t.Fatalf("发布占卡声明响应不正确：%s", w.Body.String())
	}
	return resp.Notice
}

func (e *wsEnv) createRequest(user, nodeID string, body map[string]any) NodeGPURequest {
	e.t.Helper()
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/" + nodeID + "/gpu-requests", user: user, body: body})
	wsExpect(e.t, w, http.StatusOK, "")
	resp := wsDecode[wsRequestResp](e.t, w)
	if !resp.OK || resp.Request.ID <= 0 {
		e.t.Fatalf("发起约卡请求响应不正确：%s", w.Body.String())
	}
	return resp.Request
}

func (e *wsEnv) respond(user string, id int64, action string, reply string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/user/nodes/gpu-requests/%d/respond", id), user: user, body: map[string]any{"action": action, "reply_message": reply}})
}

func (e *wsEnv) createPoints(user string, body map[string]any) PointsRequest {
	e.t.Helper()
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/points-requests", user: user, body: body})
	wsExpect(e.t, w, http.StatusOK, "")
	resp := wsDecode[wsPointsResp](e.t, w)
	if !resp.OK || resp.Item.RequestID <= 0 {
		e.t.Fatalf("提交积分申请响应不正确：%s", w.Body.String())
	}
	return resp.Item
}

func (e *wsEnv) adminCall(method string, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(wsCall{method: method, path: path, user: "root", role: "admin", body: body})
}

func wsJSONKeys(t *testing.T, v any) []string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func wsAssertKeys(t *testing.T, what string, v any, want ...string) {
	t.Helper()
	sort.Strings(want)
	got := wsJSONKeys(t, v)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s 的 JSON 字段与白名单不一致：\n实际 %v\n期望 %v", what, got, want)
	}
}

func wsIntsEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------- 纯函数 ----------

func TestGPUDeviceIdle(t *testing.T) {
	cases := []struct {
		name        string
		procs       int
		used, total float64
		want        bool
	}{
		{"无进程且显存几乎为空", 0, 300, 81920, true},
		{"无进程但显存占用超过 5%", 0, 4500, 81920, false},
		{"恰好 5% 不算空闲", 0, 500, 10000, false},
		{"略低于 5%", 0, 499, 10000, true},
		{"有计算进程", 1, 0, 81920, false},
		{"显存总量未知时只看进程数", 0, 1000, 0, true},
		{"显存总量为负时只看进程数", 0, 1000, -1, true},
		{"总量未知但有进程", 2, 0, 0, false},
	}
	for _, tc := range cases {
		if got := gpuDeviceIdle(tc.procs, tc.used, tc.total); got != tc.want {
			t.Errorf("%s：gpuDeviceIdle(%d, %.0f, %.0f) = %v，期望 %v", tc.name, tc.procs, tc.used, tc.total, got, tc.want)
		}
	}
}

func TestFormatUserDisplayName(t *testing.T) {
	cases := []struct{ username, realName, want string }{
		{"alice", "Alice Wang", "alice (Alice Wang)"},
		{"alice", "", "alice"},
		{"alice", "alice", "alice"},
		{" bob ", " 张三 ", "bob (张三)"},
		{"carol", "   ", "carol"},
		{"", "无名", ""},
	}
	for _, tc := range cases {
		if got := formatUserDisplayName(tc.username, tc.realName); got != tc.want {
			t.Errorf("formatUserDisplayName(%q, %q) = %q，期望 %q", tc.username, tc.realName, got, tc.want)
		}
	}
}

func TestClipWorkspaceTextAndGPUIndexLists(t *testing.T) {
	if got := clipWorkspaceText("  你好\x00世界  ", 10); got != "你好世界" {
		t.Fatalf("应去掉首尾空白与 NUL：%q", got)
	}
	if got := clipWorkspaceText(strings.Repeat("训", 50), 40); utf8.RuneCountInString(got) != 40 {
		t.Fatalf("应按字符截断到 40 个：%d", utf8.RuneCountInString(got))
	}
	if got := clipWorkspaceText("abcdef", 0); got != "abcdef" {
		t.Fatalf("maxRunes<=0 不截断：%q", got)
	}

	got, err := normalizeGPUIndexList([]int{3, 1, 3, 0})
	if err != nil || !wsIntsEqual(got, []int{0, 1, 3}) {
		t.Fatalf("应去重并升序：%v %v", got, err)
	}
	if got, err := normalizeGPUIndexList(nil); err != nil || len(got) != 0 {
		t.Fatalf("空列表合法：%v %v", got, err)
	}
	for _, bad := range [][]int{{-1}, {256}} {
		if _, err := normalizeGPUIndexList(bad); err == nil {
			t.Fatalf("%v 应被拒绝", bad)
		}
	}
	tooMany := make([]int, 0, 65)
	for i := 0; i < 65; i++ {
		tooMany = append(tooMany, i)
	}
	if _, err := normalizeGPUIndexList(tooMany); err == nil {
		t.Fatal("超过 64 块 GPU 应被拒绝")
	}

	if got := decodeGPUIndicesJSON("[2,0,2,999,-1]"); !wsIntsEqual(got, []int{0, 2}) {
		t.Fatalf("解析时应去重、丢弃越界值：%v", got)
	}
	for _, raw := range []string{"", "garbage", "null"} {
		if got := decodeGPUIndicesJSON(raw); got == nil || len(got) != 0 {
			t.Fatalf("%q 应解析为空列表（非 nil）：%#v", raw, got)
		}
	}
	if got := encodeGPUIndicesJSON([]int{2, 1, 1}); got != "[1,2]" {
		t.Fatalf("编码应规范化：%s", got)
	}
	if got := encodeGPUIndicesJSON(nil); got != "[]" {
		t.Fatalf("空列表编码为 []：%s", got)
	}
}

func TestMergeGPUVisibilityPoliciesAndExclusiveSets(t *testing.T) {
	if sc := mergeGPUVisibilityPolicies(nil); sc.Restricted {
		t.Fatal("没有本地账号策略时不受限")
	}
	if sc := mergeGPUVisibilityPolicies([]*NodeUserGPUVisibility{nil}); sc.Restricted {
		t.Fatal("账号没有策略即不受限")
	}
	if sc := mergeGPUVisibilityPolicies([]*NodeUserGPUVisibility{{GPUIndices: []int{1}}, nil}); sc.Restricted {
		t.Fatal("任一本地账号不受限，合并后不受限")
	}
	deny := mergeGPUVisibilityPolicies([]*NodeUserGPUVisibility{{DenyAll: true}})
	if !deny.Restricted || deny.allows(0) {
		t.Fatal("deny_all 时不可见任何 GPU")
	}
	mixed := mergeGPUVisibilityPolicies([]*NodeUserGPUVisibility{{GPUIndices: []int{1, 3}}, {DenyAll: true}})
	if !mixed.Restricted || !mixed.allows(1) || !mixed.allows(3) || mixed.allows(0) || mixed.allows(2) {
		t.Fatalf("应只允许 1、3：%+v", mixed)
	}

	mine, other := exclusiveGPUSets([]NodeExclusiveGPUAssignment{
		{LocalUsername: "alice_a", GPUIndices: []int{0}},
		{LocalUsername: "bob", GPUIndices: []int{1, 2}},
		{LocalUsername: " ", GPUIndices: []int{3}},
	}, []string{"alice_a", "alice_b"})
	if !mine[0] || len(mine) != 1 || !other[1] || !other[2] || len(other) != 2 {
		t.Fatalf("独享 GPU 拆分不正确：mine=%v other=%v", mine, other)
	}

	// 节点关闭独享模式时，残留的分配不再生效。
	rt := userNodeRuntime{
		StatusKnown: true,
		Status:      NodeStatus{GPUCount: 4, SSHExclusiveEnabled: false},
		Exclusive:   []NodeExclusiveGPUAssignment{{LocalUsername: "bob", GPUIndices: []int{1}}},
	}
	if sc := buildNodeGPUScope(rt, []string{"alice_a"}); len(sc.ExclusiveOther) != 0 || sc.KnownCount != 4 {
		t.Fatalf("关闭独享模式后不应有独享标记：%+v", sc)
	}
}

func TestPointsRequestCreditPlan(t *testing.T) {
	amount := 50.0
	plan, err := pointsRequestCreditPlanFor(PointsRequest{RequestID: 7, PointsType: "general", ApprovedAmount: &amount})
	if err != nil || plan.Scope != "general" || plan.Method != "points_adjust_plus" || plan.Amount != 50 || plan.Reason != "积分申请 #7 通过" || plan.NodeID != "" {
		t.Fatalf("通用积分加分动作不正确：%+v %v", plan, err)
	}
	plan, err = pointsRequestCreditPlanFor(PointsRequest{RequestID: 8, PointsType: "node_exclusive", NodeID: " n1 ", ApprovedAmount: &amount, ReviewNote: "按课题组配额"})
	if err != nil || plan.Scope != "node_exclusive" || plan.Method != "points_adjust_node_plus" || plan.NodeID != "n1" || plan.Reason != "积分申请 #8 通过：按课题组配额" {
		t.Fatalf("节点专属积分加分动作不正确：%+v %v", plan, err)
	}
	if _, err := pointsRequestCreditPlanFor(PointsRequest{RequestID: 9, PointsType: "general"}); err == nil {
		t.Fatal("没有通过额度时不能加分")
	}
	if _, err := pointsRequestCreditPlanFor(PointsRequest{RequestID: 10, PointsType: "node_exclusive", ApprovedAmount: &amount}); err == nil {
		t.Fatal("节点专属积分缺少节点时不能加分")
	}
	if _, err := pointsRequestCreditPlanFor(PointsRequest{RequestID: 11, PointsType: "carryover", ApprovedAmount: &amount}); err == nil {
		t.Fatal("不支持的积分类型不能加分")
	}
}

// ---------- 实时看板 ----------

func wsPrivacyFixture(now time.Time) userLiveNodeInput {
	usedMB := 2048.0
	softMB := 10240.0
	return userLiveNodeInput{
		NodeID:         "n1",
		LocalUsernames: []string{"alice_l"},
		Me:             "alice",
		Runtime: userNodeRuntime{
			StatusKnown: true,
			Status: NodeStatus{
				NodeID: "n1", LastSeenAt: now.Add(-30 * time.Second), IntervalSeconds: 60,
				CPUModel: "Xeon Gold", CPUCount: 64, GPUModel: "A100", GPUCount: 4,
				DiskTotalGB: 1000, DiskUsedGB: 250, HomeTotalGB: 1000, HomeUsedGB: 250, MntTotalGB: 8000, MntUsedGB: 2000,
				OSVersion: "Ubuntu-SECRET-OS", KernelVersion: "6.8.0-SECRET-KERNEL", AgentVersion: "agent-SECRET-VER",
				NodeIP: "10.20.30.40", NodeMAC: "aa:bb:cc:dd:ee:ff", SSHActiveCount: 7, SSHGuardEnabled: true,
				SSHExclusiveEnabled: true, PointsInterceptEnabled: true, SecurityEventCount7d: 9, SuspiciousUserCount7d: 2,
				CostTotal: 999, GPUProcessCount: 3, CPUProcessCount: 40, UsageRecordsCount: 11,
			},
			MonitorKnown: true,
			Monitor: NodeMonitorStatus{
				NodeID: "n1", ReportTS: now.Add(-40 * time.Second), MonitorMetricsAvailable: true,
				HostCPUPercent: 37.25, HostMemoryTotalMB: 512000, HostMemoryUsedMB: 128000, HostLoad1: 12, AgentMemoryMB: 64,
				GPUDevices: []GPUDeviceStatus{
					{Index: 0, UUID: "GPU-SECRET-UUID-0", BusID: "SECRET-BUS-0", Name: "A100", MemoryUsedMB: 100, MemoryTotalMB: 81920, TemperatureC: 35, PowerDrawW: 60},
					{Index: 1, UUID: "GPU-SECRET-UUID-1", Name: "A100", UtilizationPct: 95, MemoryUsedMB: 40000, MemoryTotalMB: 81920, TemperatureC: 71, ComputeProcesses: 1},
					{Index: 2, UUID: "GPU-SECRET-UUID-2", Name: "A100", MemoryTotalMB: 81920},
					{Index: 3, UUID: "GPU-SECRET-UUID-3", Name: "A100", MemoryTotalMB: 81920},
				},
			},
			SnapshotKnown: true,
			Snapshot: NodeRuntimeSnapshot{
				ReportID: "rep-SECRET", NodeID: "n1", ReportTS: now.Add(-40 * time.Second), CPUPercentSum: 1234.56, MemoryMBSum: 90000,
				GPUProcessCount: 3, SSHUserCount: 2, SSHUsers: []string{"carol_secret_ssh"}, CostTotal: 77,
			},
			Visibility: []*NodeUserGPUVisibility{{NodeID: "n1", LocalUsername: "alice_l", GPUIndices: []int{0, 1}, Reason: "SECRET-REASON", UpdatedBy: "SECRET-ADMIN"}},
			Exclusive: []NodeExclusiveGPUAssignment{
				{LocalUsername: "alice_l", GPUIndices: []int{1}},
				{LocalUsername: "bob_l", GPUIndices: []int{0}},
			},
		},
		Info: &UserMappedNodeInfo{
			NodeID: "n1", LocalUsername: "alice_l", EffectiveGPUPricePerMinute: 0.25, GPUPriceSource: "SECRET-SOURCE",
			EffectiveCPUPricePerCoreMinute: 0.01, CPUPriceSource: "SECRET-SOURCE", BillingEnabled: true,
			HomeQuotaMountpoint: "/home", HomeQuotaUsedMB: &usedMB, HomeQuotaSoftMB: &softMB, HomeQuotaEnforced: true,
		},
		Notices: []NodeGPUNotice{
			{ID: 1, NodeID: "n1", Username: "alice", GPUIndices: []int{1}, TaskType: "训练", Status: "active", AllowRequest: true, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)},
			{ID: 2, NodeID: "n1", Username: "bob", GPUIndices: []int{0}, Status: "active", StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)},
			{ID: 3, NodeID: "n1", Username: "ghost", GPUIndices: []int{2}, Status: "active", ExpiresAt: now.Add(time.Hour)},
			{ID: 4, NodeID: "n1", Username: "bob", GPUIndices: []int{3}, Status: "active", ExpiresAt: now.Add(-time.Minute)},
			{ID: 5, NodeID: "n9", Username: "bob", GPUIndices: []int{3}, Status: "active", ExpiresAt: now.Add(time.Hour)},
			{ID: 6, NodeID: "n1", Username: "zed_stranger", GPUIndices: []int{2}, TaskType: "推理", AllowRequest: true, Status: "active", StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(3 * time.Hour)},
		},
		// zed_stranger 绑定了该节点但没有与 alice 互见；即使姓名表里有他，也不能出现在响应里。
		MappedUsers: []string{"alice", "bob", "zed_stranger"},
		Contacts:    map[string]bool{"bob": true},
		RealNames:   map[string]string{"alice": "Alice", "bob": "Bob Li", "zed_stranger": "神秘人"},
		SSHHost:     " ssh.example.edu ",
		Now:         now,
	}
}

func TestBuildUserLiveNodeOnlyExposesPrivacySafeFields(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, beijingLocation)
	node := buildUserLiveNode(wsPrivacyFixture(now))

	raw, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"10.20.30.40", "aa:bb:cc", "SECRET", "carol_secret_ssh", "ghost", "zed_stranger", "神秘人"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("看板响应泄漏了 %q：%s", secret, raw)
		}
	}
	wsAssertKeys(t, "节点", node,
		"node_id", "local_username", "local_usernames", "online", "last_heartbeat_at",
		"cpu_model", "cpu_count", "gpu_model", "gpu_count",
		"cpu_percent_sum", "host_cpu_percent", "memory_used_mb", "memory_total_mb",
		"metrics_available", "metrics_fresh", "metrics_report_at", "disk_mounts",
		"billing_enabled", "effective_gpu_price_per_minute", "effective_cpu_price_per_core_minute",
		"home_quota_mountpoint", "home_quota_used_mb", "home_quota_soft_mb", "home_quota_hard_mb",
		"ssh_host", "gpu_visibility_restricted", "idle_gpu_count", "gpus", "notices", "peers",
	)
	wsAssertKeys(t, "GPU", node.GPUs[0],
		"index", "name", "utilization_percent", "memory_used_mb", "memory_total_mb", "temperature_c",
		"compute_processes", "idle", "exclusive_mine", "exclusive_other",
	)
	wsAssertKeys(t, "同节点用户", node.Peers[0], "username", "display_name")
	wsAssertKeys(t, "磁盘", node.DiskMounts[0], "mountpoint", "used_gb", "total_gb", "used_percent")
	wsAssertKeys(t, "占卡声明", node.Notices[0],
		"id", "node_id", "username", "display_name", "gpu_indices", "task_type", "note", "allow_request",
		"starts_at", "expires_at", "status", "is_mine", "identity_revealed", "remaining_minutes", "created_at", "updated_at",
	)

	if !node.Online || !node.MetricsFresh || node.SSHHost != "ssh.example.edu" || node.LocalUsername != "alice_l" {
		t.Fatalf("基本状态不正确：%+v", node)
	}
	if node.CPUPercentSum != 1234.6 || node.HostCPUPercent != 37.3 || node.MemoryUsedMB != 128000 || node.MemoryTotalMB != 512000 {
		t.Fatalf("CPU / 内存指标不正确：%+v", node)
	}
	if node.EffectiveGPUPricePerMinute != 0.25 || !node.BillingEnabled || node.HomeQuotaUsedMB == nil || *node.HomeQuotaUsedMB != 2048 || node.HomeQuotaHardMB != nil {
		t.Fatalf("价格 / 配额不正确：%+v", node)
	}
	// /home 与根分区是同一文件系统时不重复列出。
	if len(node.DiskMounts) != 2 || node.DiskMounts[0].Mountpoint != "/" || node.DiskMounts[0].UsedPercent != 25 || node.DiskMounts[1].Mountpoint != "/mnt" {
		t.Fatalf("磁盘挂载点不正确：%+v", node.DiskMounts)
	}
	// 可见性策略只放行 GPU 0、1；GPU 0 独享给别人，GPU 1 独享给我。
	if !node.GPUVisibilityRestricted || len(node.GPUs) != 2 || node.GPUs[0].Index != 0 || node.GPUs[1].Index != 1 {
		t.Fatalf("GPU 可见性过滤不正确：%+v", node.GPUs)
	}
	g0, g1 := node.GPUs[0], node.GPUs[1]
	if !g0.Idle || !g0.ExclusiveOther || g0.ExclusiveMine || g1.Idle || !g1.ExclusiveMine || g1.ExclusiveOther || node.IdleGPUCount != 1 {
		t.Fatalf("GPU 空闲 / 独享标记不正确：%+v %+v idle=%d", g0, g1, node.IdleGPUCount)
	}
	if g1.UtilizationPercent != 95 || g1.ComputeProcesses != 1 || g1.TemperatureC != 71 {
		t.Fatalf("GPU 指标不正确：%+v", g1)
	}
	// 发布者已解绑（ghost）、已到期、其他节点的声明都不展示。
	if len(node.Notices) != 3 {
		t.Fatalf("占卡声明过滤不正确：%+v", node.Notices)
	}
	if n := node.Notices[0]; n.ID != 1 || !n.IsMine || !n.IdentityRevealed || n.Username != "alice" || n.DisplayName != "alice (Alice)" || n.RemainingMinutes != 60 {
		t.Fatalf("我的占卡声明不正确：%+v", n)
	}
	// bob 已与 alice 互见：真实用户名与姓名。
	if n := node.Notices[1]; n.ID != 2 || n.IsMine || !n.IdentityRevealed || n.Username != "bob" || n.DisplayName != "bob (Bob Li)" || n.RemainingMinutes != 120 {
		t.Fatalf("已互见同学的占卡声明不正确：%+v", n)
	}
	// zed_stranger 没有互见：用户名为空、占位名，其余声明内容照常展示。
	if n := node.Notices[2]; n.ID != 6 || n.IsMine || n.IdentityRevealed || n.Username != "" || n.DisplayName != "同节点匿名成员" ||
		n.TaskType != "推理" || !n.AllowRequest || !wsIntsEqual(n.GPUIndices, []int{2}) || n.RemainingMinutes != 180 {
		t.Fatalf("陌生人的占卡声明应匿名：%+v", n)
	}
	// 同节点用户只列已互见、且仍绑定该节点的同学。
	if len(node.Peers) != 1 || node.Peers[0] != (UserLivePeer{Username: "bob", DisplayName: "bob (Bob Li)"}) {
		t.Fatalf("同节点用户不正确：%+v", node.Peers)
	}
	// 互见但已解绑的同学不出现在同节点用户里。
	in := wsPrivacyFixture(now)
	in.Contacts = map[string]bool{"bob": true, "ghost": true}
	if peers := buildUserLiveNode(in).Peers; len(peers) != 1 || peers[0].Username != "bob" {
		t.Fatalf("已解绑的互见同学不应列出：%+v", peers)
	}
	// 没有任何互见：所有他人的声明都匿名，同节点用户为空数组。
	in = wsPrivacyFixture(now)
	in.Contacts = nil
	node = buildUserLiveNode(in)
	raw, _ = json.Marshal(node)
	if !strings.Contains(string(raw), `"peers":[]`) || strings.Contains(string(raw), "bob") || strings.Contains(string(raw), "Bob Li") {
		t.Fatalf("没有互见时不应出现任何其他用户：%s", raw)
	}
	for _, n := range node.Notices {
		if n.ID != 1 && (n.Username != "" || n.IdentityRevealed || n.DisplayName != "同节点匿名成员") {
			t.Fatalf("没有互见时他人的声明应匿名：%+v", n)
		}
	}
}

func TestBuildUserLiveNodeNeverClaimsIdleOnStaleMetrics(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, beijingLocation)

	// 心跳正常但监控数据已过期：GPU 不能标为空闲。
	in := wsPrivacyFixture(now)
	in.Runtime.Monitor.ReportTS = now.Add(-10 * time.Minute)
	node := buildUserLiveNode(in)
	if !node.Online || node.MetricsFresh || node.IdleGPUCount != 0 {
		t.Fatalf("监控数据过期：online=%v fresh=%v idle=%d", node.Online, node.MetricsFresh, node.IdleGPUCount)
	}
	for _, g := range node.GPUs {
		if g.Idle {
			t.Fatalf("监控数据过期时 GPU %d 不应标为空闲", g.Index)
		}
	}

	// 节点离线。
	in = wsPrivacyFixture(now)
	in.Runtime.Status.LastSeenAt = now.Add(-time.Hour)
	node = buildUserLiveNode(in)
	if node.Online || node.MetricsFresh || node.IdleGPUCount != 0 {
		t.Fatalf("节点离线：online=%v fresh=%v idle=%d", node.Online, node.MetricsFresh, node.IdleGPUCount)
	}

	// 节点从未上报：空列表而不是 null，免费 / 计费状态取映射信息。
	node = buildUserLiveNode(userLiveNodeInput{NodeID: "n2", LocalUsernames: []string{"b", "a"}, Me: "alice", Now: now})
	raw, _ := json.Marshal(node)
	for _, frag := range []string{`"gpus":[]`, `"notices":[]`, `"peers":[]`, `"disk_mounts":[]`, `"last_heartbeat_at":null`, `"local_username":"a"`} {
		if !strings.Contains(string(raw), frag) {
			t.Fatalf("未上报节点的响应缺少 %s：%s", frag, raw)
		}
	}
}

func TestUserNodesLiveIsScopedToMappedNodes(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 2)
	e.seedNode("n2", 8)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")
	e.fb.mapUser("n2", "bob_l2", "bob")
	e.fb.realNames["bob"] = "Bob Li"
	e.fb.settings = PlatformSettings{ProvisionSSHHost: "ssh.example.edu"}
	e.fb.infos["n1|alice_l"] = UserMappedNodeInfo{EffectiveGPUPricePerMinute: 0.25, BillingEnabled: true}
	now := e.clock.Now()
	e.fb.notices = []NodeGPUNotice{
		{ID: 101, NodeID: "n1", Username: "bob", GPUIndices: []int{1}, Status: "active", ExpiresAt: now.Add(time.Hour)},
		{ID: 102, NodeID: "n2", Username: "bob", GPUIndices: []int{0}, Status: "active", ExpiresAt: now.Add(time.Hour)},
	}
	e.fb.nextID = 1000

	w := e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/live", user: "alice"})
	wsExpect(t, w, http.StatusOK, "")
	resp := wsDecode[wsLiveResp](t, w)
	if len(resp.Nodes) != 1 || resp.Nodes[0].NodeID != "n1" || resp.GeneratedAt == "" {
		t.Fatalf("只能看到自己绑定的节点：%s", w.Body.String())
	}
	node := resp.Nodes[0]
	if node.SSHHost != "ssh.example.edu" || node.EffectiveGPUPricePerMinute != 0.25 || node.LocalUsername != "alice_l" || len(node.GPUs) != 2 || node.IdleGPUCount != 2 {
		t.Fatalf("节点内容不正确：%+v", node)
	}
	// 还没有互见：bob 的声明匿名，同节点用户为空，响应原文里没有 bob 的用户名与姓名。
	if len(node.Notices) != 1 || node.Notices[0].ID != 101 || node.Notices[0].IsMine || node.Notices[0].IdentityRevealed ||
		node.Notices[0].Username != "" || node.Notices[0].DisplayName != "同节点匿名成员" {
		t.Fatalf("只应看到本节点的声明，且发布者匿名：%+v", node.Notices)
	}
	if len(node.Peers) != 0 || strings.Contains(w.Body.String(), "bob") || strings.Contains(w.Body.String(), "Bob Li") {
		t.Fatalf("没有互见时不应出现 bob：%s", w.Body.String())
	}

	// 在 n2 上的互见不影响 n1；在 n1 上互见后，bob 的声明与姓名可见，并出现在同节点用户里。
	e.fb.addContact("n2", "alice", "bob")
	w = e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/live", user: "alice"})
	if strings.Contains(w.Body.String(), "bob") {
		t.Fatalf("其他节点上的互见不应在 n1 上生效：%s", w.Body.String())
	}
	e.fb.addContact("n1", "bob", "alice")
	w = e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/live", user: "alice"})
	wsExpect(t, w, http.StatusOK, "")
	node = wsDecode[wsLiveResp](t, w).Nodes[0]
	if n := node.Notices[0]; n.Username != "bob" || n.DisplayName != "bob (Bob Li)" || !n.IdentityRevealed || n.IsMine {
		t.Fatalf("互见后 bob 的声明应可见：%+v", n)
	}
	if len(node.Peers) != 1 || node.Peers[0].Username != "bob" || node.Peers[0].DisplayName != "bob (Bob Li)" {
		t.Fatalf("同节点用户不正确：%+v", node.Peers)
	}

	// 没有任何绑定的用户拿到空数组。
	w = e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/live", user: "carol"})
	wsExpect(t, w, http.StatusOK, "")
	if !strings.Contains(w.Body.String(), `"nodes":[]`) {
		t.Fatalf("没有绑定节点时应返回空数组：%s", w.Body.String())
	}

	// 未登录。
	wsExpect(t, e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/live"}), http.StatusUnauthorized, "")
}

// ---------- 占卡声明 ----------

func TestGPUNoticeCreateValidation(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")
	e.fb.mapUser("n2", "carol_l", "carol")
	e.fb.realNames["alice"] = "Alice"
	e.fb.visibility["n1|alice_l"] = &NodeUserGPUVisibility{GPUIndices: []int{0, 1, 2}}
	st := e.fb.statuses["n1"]
	st.SSHExclusiveEnabled = true
	e.fb.statuses["n1"] = st
	e.fb.exclusive["n1"] = []NodeExclusiveGPUAssignment{{LocalUsername: "bob_l", GPUIndices: []int{2}}}
	path := "/api/user/nodes/n1/gpu-notices"

	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n2/gpu-notices", user: "alice", body: map[string]any{"gpu_indices": []int{0}, "duration_hours": 1}}), http.StatusForbidden, "node_not_mapped")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: "{not json"}), http.StatusBadRequest, "")
	for _, tc := range []struct {
		name   string
		body   map[string]any
		reason string
	}{
		{"没有选择 GPU", map[string]any{"gpu_indices": []int{}, "duration_hours": 1}, "invalid_gpu_indices"},
		{"GPU 序号为负", map[string]any{"gpu_indices": []int{-1}, "duration_hours": 1}, "invalid_gpu_indices"},
		{"时长过短", map[string]any{"gpu_indices": []int{0}, "duration_hours": 0.25}, "invalid_duration"},
		{"时长为 0", map[string]any{"gpu_indices": []int{0}}, "invalid_duration"},
		{"时长超过 168 小时", map[string]any{"gpu_indices": []int{0}, "duration_hours": 168.5}, "invalid_duration"},
		{"GPU 不存在", map[string]any{"gpu_indices": []int{4}, "duration_hours": 1}, "invalid_gpu_indices"},
		{"GPU 不可见", map[string]any{"gpu_indices": []int{3}, "duration_hours": 1}, "gpu_not_visible"},
		{"GPU 独享给他人", map[string]any{"gpu_indices": []int{2}, "duration_hours": 1}, "gpu_exclusive_other"},
	} {
		w := e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: tc.body})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.reason) {
			t.Fatalf("%s：期望 400 %s，实际 %d：%s", tc.name, tc.reason, w.Code, w.Body.String())
		}
	}
	if len(e.fb.notices) != 0 {
		t.Fatalf("校验失败时不应写入：%+v", e.fb.notices)
	}

	n := e.createNotice("alice", "n1", map[string]any{
		"gpu_indices": []int{1, 0, 1}, "duration_hours": 0.5,
		"task_type": strings.Repeat("训", 50), "note": strings.Repeat("长", 250),
	})
	now := e.clock.Now()
	if !wsIntsEqual(n.GPUIndices, []int{0, 1}) || !n.AllowRequest || n.Status != "active" || !n.IsMine || n.DisplayName != "alice (Alice)" || n.RemainingMinutes != 30 {
		t.Fatalf("发布结果不正确：%+v", n)
	}
	if !n.ExpiresAt.Equal(now.Add(30*time.Minute)) || !n.StartsAt.Equal(now) || n.NodeID != "n1" || n.Username != "alice" {
		t.Fatalf("时间 / 归属不正确：%+v", n)
	}
	if utf8.RuneCountInString(n.TaskType) != gpuNoticeTaskTypeMaxRunes || utf8.RuneCountInString(n.Note) != gpuNoticeNoteMaxRunes {
		t.Fatalf("task_type / note 应截断到 40 / 200 字：%d %d", utf8.RuneCountInString(n.TaskType), utf8.RuneCountInString(n.Note))
	}
	n = e.createNotice("alice", "n1", map[string]any{"gpu_indices": []int{0}, "duration_hours": 168, "allow_request": false})
	if n.AllowRequest || !n.ExpiresAt.Equal(now.Add(168*time.Hour)) {
		t.Fatalf("allow_request=false / 168 小时未生效：%+v", n)
	}
}

func TestGPUNoticeAtMostThreeActivePerUserAndNode(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n2", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")
	body := map[string]any{"gpu_indices": []int{0}, "duration_hours": 1}

	first := e.createNotice("alice", "n1", body)
	e.createNotice("alice", "n1", body)
	e.createNotice("alice", "n1", body)
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-notices", user: "alice", body: body})
	wsExpect(t, w, http.StatusConflict, "gpu_notice_limit_reached")

	// 上限按 (用户, 节点) 计算。
	e.createNotice("alice", "n2", body)
	e.createNotice("bob", "n1", body)

	// 释放一条后可以再发布。
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/user/nodes/n1/gpu-notices/%d/release", first.ID), user: "alice"}), http.StatusOK, "")
	e.createNotice("alice", "n1", body)
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-notices", user: "alice", body: body}), http.StatusConflict, "gpu_notice_limit_reached")

	// 到期的声明不占名额。
	e.clock.Advance(61 * time.Minute)
	for i := 0; i < 3; i++ {
		e.createNotice("alice", "n1", body)
	}
}

func TestGPUNoticeReleaseAndExtendAreOwnerOnly(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n2", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")
	e.fb.mapUser("n2", "carol_l", "carol")
	now := e.clock.Now()
	n := e.createNotice("alice", "n1", map[string]any{"gpu_indices": []int{0}, "duration_hours": 2})
	release := func(user, nodeID string, id int64) *httptest.ResponseRecorder {
		return e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/user/nodes/%s/gpu-notices/%d/release", nodeID, id), user: user})
	}
	extend := func(user, nodeID string, id int64, body any) *httptest.ResponseRecorder {
		return e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/user/nodes/%s/gpu-notices/%d/extend", nodeID, id), user: user, body: body})
	}

	wsExpect(t, release("bob", "n1", n.ID), http.StatusForbidden, "gpu_notice_not_owner")
	wsExpect(t, extend("bob", "n1", n.ID, map[string]any{"add_hours": 1}), http.StatusForbidden, "gpu_notice_not_owner")
	wsExpect(t, release("carol", "n1", n.ID), http.StatusForbidden, "node_not_mapped")
	wsExpect(t, release("alice", "n2", n.ID), http.StatusNotFound, "not_found")
	wsExpect(t, release("alice", "n1", 9999), http.StatusNotFound, "not_found")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-notices/abc/release", user: "alice"}), http.StatusBadRequest, "")
	wsExpect(t, extend("alice", "n1", n.ID, map[string]any{"add_hours": 0.25}), http.StatusBadRequest, "invalid_duration")
	wsExpect(t, extend("alice", "n1", n.ID, map[string]any{"add_hours": 72.5}), http.StatusBadRequest, "invalid_duration")
	wsExpect(t, extend("alice", "n1", n.ID, nil), http.StatusBadRequest, "")

	w := extend("alice", "n1", n.ID, map[string]any{"add_hours": 3})
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsNoticeResp](t, w); !got.OK || !got.Notice.ExpiresAt.Equal(now.Add(5*time.Hour)) || got.Notice.RemainingMinutes != 300 {
		t.Fatalf("延长 3 小时后应在 5 小时后到期：%s", w.Body.String())
	}

	w = release("alice", "n1", n.ID)
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsNoticeResp](t, w); !got.OK || got.Notice.Status != "released" || got.Notice.RemainingMinutes != 0 {
		t.Fatalf("释放结果不正确：%s", w.Body.String())
	}
	wsExpect(t, release("alice", "n1", n.ID), http.StatusConflict, "gpu_notice_not_active")
	wsExpect(t, extend("alice", "n1", n.ID, map[string]any{"add_hours": 1}), http.StatusConflict, "gpu_notice_not_active")

	// 到期时间最多到 now + 168 小时。
	full := e.createNotice("alice", "n1", map[string]any{"gpu_indices": []int{1}, "duration_hours": 168})
	wsExpect(t, extend("alice", "n1", full.ID, map[string]any{"add_hours": 1}), http.StatusConflict, "gpu_notice_extend_capped")
	long := e.createNotice("alice", "n1", map[string]any{"gpu_indices": []int{2}, "duration_hours": 100})
	w = extend("alice", "n1", long.ID, map[string]any{"add_hours": 72})
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsNoticeResp](t, w); !got.Notice.ExpiresAt.Equal(now.Add(168 * time.Hour)) {
		t.Fatalf("延长后应封顶在 168 小时：%s", w.Body.String())
	}

	// 已到期的声明不能释放或延长。
	short := e.createNotice("alice", "n2", map[string]any{"gpu_indices": []int{0}, "duration_hours": 0.5})
	e.clock.Advance(time.Hour)
	wsExpect(t, release("alice", "n2", short.ID), http.StatusConflict, "gpu_notice_not_active")
	wsExpect(t, extend("alice", "n2", short.ID, map[string]any{"add_hours": 1}), http.StatusConflict, "gpu_notice_not_active")
}

// ---------- 约卡请求 ----------

func TestGPURequestCreateValidation(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	e.seedNode("n9", 4)
	for _, m := range [][3]string{
		{"n1", "alice_l", "alice"}, {"n1", "bob_l", "bob"}, {"n1", "carol_l", "carol"},
		{"n2", "alice_l", "alice"}, {"n2", "dave_l", "dave"}, {"n9", "erin_l", "erin"},
	} {
		e.fb.mapUser(m[0], m[1], m[2])
	}
	e.fb.realNames["bob"] = "Bob Li"
	e.fb.realNames["dave"] = "Dave Zhou"
	path := "/api/user/nodes/n1/gpu-requests"

	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n9/gpu-requests", user: "alice", body: map[string]any{}}), http.StatusForbidden, "node_not_mapped")
	for _, tc := range []struct {
		name   string
		body   map[string]any
		reason string
	}{
		{"不能发给自己", map[string]any{"to_username": "alice"}, "invalid_target"},
		{"时长过短", map[string]any{"duration_hours": 0.25}, "invalid_duration"},
		{"时长过长", map[string]any{"duration_hours": 200}, "invalid_duration"},
		{"GPU 不存在", map[string]any{"gpu_indices": []int{7}}, "invalid_gpu_indices"},
		{"notice_id 不合法", map[string]any{"notice_id": 0}, "invalid_notice"},
	} {
		w := e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: tc.body})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.reason) {
			t.Fatalf("%s：期望 400 %s，实际 %d：%s", tc.name, tc.reason, w.Code, w.Body.String())
		}
	}

	// 定向请求只能发给已互见的同学。没有互见时，不论对方是否绑定该节点、是否存在，都得到同一个 403，
	// 不能借此试探谁在该节点上。
	var notRevealedBody string
	for _, to := range []string{"bob", "dave", "nobody_at_all"} {
		w := e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: map[string]any{"to_username": to}})
		wsExpect(t, w, http.StatusForbidden, "gpu_peer_not_revealed")
		if !strings.Contains(w.Body.String(), "尚未与该同学建立沟通，请先通过广播或针对用卡声明发起匿名约卡") {
			t.Fatalf("403 应给出中文原因：%s", w.Body.String())
		}
		if notRevealedBody == "" {
			notRevealedBody = w.Body.String()
		} else if w.Body.String() != notRevealedBody {
			t.Fatalf("不同用户名的 403 响应不应有差别：%s vs %s", notRevealedBody, w.Body.String())
		}
	}
	if len(e.fb.requests) != 0 {
		t.Fatalf("被拒绝的请求不应写入：%+v", e.fb.requests)
	}
	// 互见但对方已不在该节点上（frank 从未绑定 n1）：此时才提示对方没有绑定该节点。
	e.fb.addContact("n1", "alice", "frank")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: map[string]any{"to_username": "frank"}}), http.StatusBadRequest, "target_not_on_node")
	// 在 n2 上与 dave 互见，不能在 n1 上定向给 dave。
	e.fb.addContact("n2", "alice", "dave")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: map[string]any{"to_username": "dave"}}), http.StatusForbidden, "gpu_peer_not_revealed")

	e.fb.addContact("n1", "bob", "alice")
	r := e.createRequest("alice", "n1", map[string]any{"to_username": "bob", "gpu_indices": []int{1}, "message": "  想借一下 GPU 1  "})
	if r.ToUsername != "bob" || r.ToDisplayName != "bob (Bob Li)" || !r.IdentityRevealed || r.IsBroadcast || r.DurationHours != 2 || r.Status != "pending" || r.Message != "想借一下 GPU 1" {
		t.Fatalf("定向请求结果不正确：%+v", r)
	}
	if !r.IsOutgoing || !r.CanCancel || r.CanRespond || r.NoticeID != nil || !wsIntsEqual(r.GPUIndices, []int{1}) {
		t.Fatalf("发起人视角的标记不正确：%+v", r)
	}
	b := e.createRequest("alice", "n1", map[string]any{"duration_hours": 4})
	if !b.IsBroadcast || b.ToUsername != "" || b.ToDisplayName != "同节点广播" || b.IdentityRevealed || b.DurationHours != 4 || len(b.GPUIndices) != 0 {
		t.Fatalf("广播请求结果不正确：%+v", b)
	}
	if b.FromUsername != "alice" || b.RepliedBy != "" || b.RepliedByDisplayName != "" {
		t.Fatalf("广播请求的发起人 / 处理人不正确：%+v", b)
	}

	// 回应占卡声明：目标默认为声明发布者，GPU 默认取声明里的 GPU。
	open := e.createNotice("bob", "n1", map[string]any{"gpu_indices": []int{2, 3}, "duration_hours": 4})
	closed := e.createNotice("bob", "n1", map[string]any{"gpu_indices": []int{0}, "duration_hours": 4, "allow_request": false})
	mine := e.createNotice("carol", "n1", map[string]any{"gpu_indices": []int{1}, "duration_hours": 4})
	elsewhere := e.createNotice("dave", "n2", map[string]any{"gpu_indices": []int{1}, "duration_hours": 4})
	released := e.createNotice("bob", "n1", map[string]any{"gpu_indices": []int{1}, "duration_hours": 4})
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/user/nodes/n1/gpu-notices/%d/release", released.ID), user: "bob"}), http.StatusOK, "")

	for _, tc := range []struct {
		name   string
		body   map[string]any
		code   int
		reason string
	}{
		{"GPU 不在声明里", map[string]any{"notice_id": open.ID, "gpu_indices": []int{1}}, http.StatusBadRequest, "invalid_gpu_indices"},
		// carol 与 bob、alice 都没有互见：带 to_username 一律 403，猜中发布者与否得到的响应相同。
		{"带 to_username 但未互见（猜中发布者）", map[string]any{"notice_id": open.ID, "to_username": "bob"}, http.StatusForbidden, "gpu_peer_not_revealed"},
		{"带 to_username 但未互见（猜错发布者）", map[string]any{"notice_id": open.ID, "to_username": "alice"}, http.StatusForbidden, "gpu_peer_not_revealed"},
		{"声明未开放约卡", map[string]any{"notice_id": closed.ID}, http.StatusConflict, "gpu_notice_not_accepting_requests"},
		{"回应自己的声明", map[string]any{"notice_id": mine.ID}, http.StatusBadRequest, "invalid_target"},
		{"声明不存在", map[string]any{"notice_id": 99999}, http.StatusNotFound, "not_found"},
		{"声明在其他节点", map[string]any{"notice_id": elsewhere.ID}, http.StatusNotFound, "not_found"},
		{"声明已释放", map[string]any{"notice_id": released.ID}, http.StatusConflict, "gpu_notice_not_active"},
	} {
		w := e.do(wsCall{method: http.MethodPost, path: path, user: "carol", body: tc.body})
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.reason) {
			t.Fatalf("%s：期望 %d %s，实际 %d：%s", tc.name, tc.code, tc.reason, w.Code, w.Body.String())
		}
	}
	// 针对声明的匿名约卡：后端取声明发布者作为目标，但响应里不透露是谁。
	w := e.do(wsCall{method: http.MethodPost, path: path, user: "carol", body: map[string]any{"notice_id": open.ID}})
	wsExpect(t, w, http.StatusOK, "")
	if strings.Contains(w.Body.String(), "bob") || strings.Contains(w.Body.String(), "Bob Li") {
		t.Fatalf("针对声明的请求不应泄漏发布者：%s", w.Body.String())
	}
	r = wsDecode[wsRequestResp](t, w).Request
	if r.ToUsername != "" || r.ToDisplayName != "用卡声明发布者（匿名）" || r.IdentityRevealed || r.IsBroadcast || !r.IsOutgoing || !r.CanCancel {
		t.Fatalf("针对声明的请求应匿名返回：%+v", r)
	}
	if r.FromUsername != "carol" || !wsIntsEqual(r.GPUIndices, []int{2, 3}) || r.NoticeID == nil || *r.NoticeID != open.ID {
		t.Fatalf("回应声明的请求不正确：%+v", r)
	}
	if stored := e.fb.requests[len(e.fb.requests)-1]; stored.ID != r.ID || stored.ToUsername != "bob" {
		t.Fatalf("后端应把目标记为声明发布者：%+v", stored)
	}
	r = e.createRequest("carol", "n1", map[string]any{"notice_id": open.ID, "gpu_indices": []int{3}})
	if !wsIntsEqual(r.GPUIndices, []int{3}) || r.ToUsername != "" {
		t.Fatalf("应只请求声明中的 GPU 3：%+v", r)
	}
	// 与 alice 互见后，to_username=alice 配上 bob 的声明才会得到“与发布者不一致”（alice 本来就是可见的人）。
	e.fb.addContact("n1", "carol", "alice")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: path, user: "carol", body: map[string]any{"notice_id": open.ID, "to_username": "alice"}}), http.StatusBadRequest, "invalid_target")
}

func TestGPURequestRateLimitPerSenderAndNode(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n2", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")

	for i := 0; i < 3; i++ {
		e.createRequest("alice", "n1", map[string]any{})
		e.clock.Advance(time.Minute)
	}
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-requests", user: "alice", body: map[string]any{}})
	wsExpect(t, w, http.StatusTooManyRequests, "gpu_request_rate_limited")
	if !strings.Contains(w.Body.String(), "每小时最多发起 3 次约卡请求") {
		t.Fatalf("429 应给出中文原因：%s", w.Body.String())
	}
	// 限流按 (发起人, 节点) 计算。
	e.createRequest("alice", "n2", map[string]any{})
	e.createRequest("bob", "n1", map[string]any{})

	// 第 1 条（T+0）滑出一小时窗口后恢复一个名额，T+1、T+2 两条仍在窗口内。
	e.clock.Advance(57*time.Minute + 30*time.Second)
	e.createRequest("alice", "n1", map[string]any{})
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-requests", user: "alice", body: map[string]any{}}), http.StatusTooManyRequests, "gpu_request_rate_limited")
}

func TestGPURequestRespondPermissions(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	for _, m := range [][3]string{
		{"n1", "alice_l", "alice"}, {"n1", "bob_l", "bob"}, {"n1", "carol_l", "carol"},
		{"n2", "alice_l", "alice"}, {"n2", "dave_l", "dave"},
	} {
		e.fb.mapUser(m[0], m[1], m[2])
	}
	e.fb.addContact("n1", "alice", "bob") // 定向请求的前提
	direct := e.createRequest("alice", "n1", map[string]any{"to_username": "bob"})
	broadcast := e.createRequest("alice", "n1", map[string]any{})
	toCancel := e.createRequest("alice", "n1", map[string]any{})

	wsExpect(t, e.respond("carol", direct.ID, "accept", ""), http.StatusNotFound, "not_found")
	wsExpect(t, e.respond("dave", broadcast.ID, "accept", ""), http.StatusNotFound, "not_found")
	wsExpect(t, e.respond("alice", direct.ID, "accept", ""), http.StatusForbidden, "gpu_request_not_allowed")
	wsExpect(t, e.respond("bob", direct.ID, "cancel", ""), http.StatusForbidden, "gpu_request_not_allowed")
	wsExpect(t, e.respond("bob", direct.ID, "approve", ""), http.StatusBadRequest, "invalid_action")
	wsExpect(t, e.respond("bob", 99999, "accept", ""), http.StatusNotFound, "not_found")

	e.clock.Advance(5 * time.Minute)
	w := e.respond("bob", direct.ID, "ACCEPT", "  好的，下午两点后可以用  ")
	wsExpect(t, w, http.StatusOK, "")
	got := wsDecode[wsRequestResp](t, w).Request
	if got.Status != "accepted" || got.RepliedBy != "bob" || got.ReplyMessage != "好的，下午两点后可以用" || got.RepliedAt == nil || !got.RepliedAt.Equal(e.clock.Now()) || got.CanRespond {
		t.Fatalf("接受结果不正确：%+v", got)
	}
	wsExpect(t, e.respond("bob", direct.ID, "decline", ""), http.StatusConflict, "gpu_request_not_pending")
	wsExpect(t, e.respond("alice", direct.ID, "cancel", ""), http.StatusConflict, "gpu_request_not_pending")

	// 广播请求：节点上除发起人外的任何人都可以处理。拒绝不产生互见，carol 看到的发起人仍是匿名的。
	w = e.respond("carol", broadcast.ID, "decline", "这周都在用")
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsRequestResp](t, w).Request; got.Status != "declined" || got.RepliedBy != "carol" || got.RepliedByDisplayName != "carol" ||
		got.FromUsername != "" || got.FromDisplayName != "同节点匿名同学" || got.IdentityRevealed {
		t.Fatalf("拒绝结果不正确：%+v", got)
	}

	w = e.respond("alice", toCancel.ID, "cancel", "")
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsRequestResp](t, w).Request; got.Status != "cancelled" || got.RepliedBy != "alice" || got.CanCancel || got.IdentityRevealed {
		t.Fatalf("撤回结果不正确：%+v", got)
	}
	// 只有一次接受（alice 与 bob 在 n1 上，本来就已互见）：拒绝与撤回都不写入互见记录。
	if rows := e.fb.contactRows(); len(rows) != 1 || rows[0].NodeID != "n1" || rows[0].UserA != "alice" || rows[0].UserB != "bob" || rows[0].RevealedByRequestID != nil {
		t.Fatalf("互见记录不正确：%+v", rows)
	}
	wsExpect(t, e.respond("bob", toCancel.ID, "accept", ""), http.StatusConflict, "gpu_request_not_pending")

	// 解绑节点后不能再处理该节点的广播请求。
	later := e.createRequest("bob", "n1", map[string]any{})
	e.fb.unmapUser("n1", "carol")
	wsExpect(t, e.respond("carol", later.ID, "accept", ""), http.StatusNotFound, "not_found")
}

func TestGPURequestListShowsIncomingAndOutgoing(t *testing.T) {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n3", 4)
	for _, m := range [][3]string{
		{"n1", "alice_l", "alice"}, {"n1", "bob_l", "bob"}, {"n1", "carol_l", "carol"},
		{"n3", "carol_l", "carol"}, {"n3", "erin_l", "erin"},
	} {
		e.fb.mapUser(m[0], m[1], m[2])
	}
	e.fb.realNames["alice"] = "Alice"
	// 定向请求的前提：alice 与 bob、carol 与 alice 已在 n1 上互见。
	e.fb.addContact("n1", "alice", "bob")
	e.fb.addContact("n1", "alice", "carol")
	step := func() { e.clock.Advance(time.Minute) }

	direct := e.createRequest("alice", "n1", map[string]any{"to_username": "bob"})
	step()
	broadcast := e.createRequest("alice", "n1", map[string]any{})
	step()
	outgoing := e.createRequest("bob", "n1", map[string]any{"to_username": "alice"})
	step()
	e.createRequest("erin", "n3", map[string]any{})                        // bob 不在 n3
	e.createRequest("carol", "n1", map[string]any{"to_username": "alice"}) // 与 bob 无关

	list := func() wsRequestList {
		w := e.do(wsCall{method: http.MethodGet, path: "/api/user/nodes/gpu-requests", user: "bob"})
		wsExpect(t, w, http.StatusOK, "")
		return wsDecode[wsRequestList](t, w)
	}
	got := list()
	if len(got.Items) != 3 || got.Items[0].ID != outgoing.ID || got.Items[1].ID != broadcast.ID || got.Items[2].ID != direct.ID {
		t.Fatalf("列表内容或顺序不正确：%+v", got.Items)
	}
	if got.PendingIncomingCount != 2 {
		t.Fatalf("待处理数应为 2：%d", got.PendingIncomingCount)
	}
	if it := got.Items[0]; !it.IsOutgoing || it.CanRespond || !it.CanCancel || it.ToDisplayName != "alice (Alice)" {
		t.Fatalf("发出的请求标记不正确：%+v", it)
	}
	if it := got.Items[1]; it.IsOutgoing || !it.CanRespond || it.CanCancel || !it.IsBroadcast || it.FromDisplayName != "alice (Alice)" {
		t.Fatalf("广播请求标记不正确：%+v", it)
	}
	if it := got.Items[2]; it.IsOutgoing || !it.CanRespond || it.IsBroadcast {
		t.Fatalf("定向请求标记不正确：%+v", it)
	}

	wsExpect(t, e.respond("bob", broadcast.ID, "accept", ""), http.StatusOK, "")
	if got := list(); got.PendingIncomingCount != 1 || got.Items[1].CanRespond {
		t.Fatalf("处理后待处理数应为 1：%+v", got)
	}
}

// ---------- 同节点身份互见（双向匿名） ----------

// wsAssertNoLeak：响应原文里不能出现任何一个 secret（用户名、真实姓名）。
func wsAssertNoLeak(t *testing.T, what string, raw string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(raw, s) {
			t.Fatalf("%s 泄漏了 %q：%s", what, s, raw)
		}
	}
}

func wsMarshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCanonicalPeerPairAndAcceptedContact(t *testing.T) {
	for _, tc := range []struct {
		x, y, a, b string
		ok         bool
	}{
		{"bob", "alice", "alice", "bob", true},
		{" alice ", "bob ", "alice", "bob", true},
		// 按字节序：'_'(0x5F) < 'b'(0x62)，与 en_US 排序（忽略下划线）相反，数据库列因此用 COLLATE "C"。
		{"ab", "a_c", "a_c", "ab", true},
		{"Zed", "alice", "Zed", "alice", true},
		{"alice", "alice", "", "", false},
		{"", "bob", "", "", false},
		{"alice", "  ", "", "", false},
	} {
		a, b, ok := canonicalPeerPair(tc.x, tc.y)
		if a != tc.a || b != tc.b || ok != tc.ok {
			t.Errorf("canonicalPeerPair(%q, %q) = (%q, %q, %v)，期望 (%q, %q, %v)", tc.x, tc.y, a, b, ok, tc.a, tc.b, tc.ok)
		}
	}

	base := NodeGPURequest{ID: 42, NodeID: "n1", FromUsername: "zed", ToUsername: "", RepliedBy: "alice"}
	accepted := base
	accepted.Status = gpuRequestStatusAccepted
	c, ok := gpuRequestPeerContact(accepted)
	if !ok || c.NodeID != "n1" || c.UserA != "alice" || c.UserB != "zed" || c.RevealedByRequestID == nil || *c.RevealedByRequestID != 42 {
		t.Fatalf("已接受的请求应产生 (n1, alice, zed, #42)：%+v %v", c, ok)
	}
	for _, st := range []string{gpuRequestStatusPending, gpuRequestStatusDeclined, gpuRequestStatusCancelled} {
		r := base
		r.Status = st
		if _, ok := gpuRequestPeerContact(r); ok {
			t.Fatalf("状态 %s 不应产生互见记录", st)
		}
	}
	selfAccepted := accepted
	selfAccepted.RepliedBy = "zed"
	if _, ok := gpuRequestPeerContact(selfAccepted); ok {
		t.Fatal("发起人与处理人是同一人时不应产生互见记录")
	}

	set := newPeerContactSet("alice", []NodePeerContact{
		{NodeID: "n1", UserA: "alice", UserB: "zed"},
		{NodeID: "n2", UserA: "_bot", UserB: "alice"},
		{NodeID: "n1", UserA: "bob", UserB: "carol"}, // 与 alice 无关
	})
	if !set.hasPeerContact("n1", "zed") || !set.hasPeerContact("n2", "_bot") || set.hasPeerContact("n2", "zed") ||
		set.hasPeerContact("n1", "bob") || set.hasPeerContact("n1", "carol") || len(set["n1"]) != 1 {
		t.Fatalf("互见集合不正确：%+v", set)
	}
}

func TestDecorateGPURequestMasksUnrevealedParties(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, beijingLocation)
	names := map[string]string{"alice": "Alice Wang", "zed_stranger": "神秘人", "tom_third": "Tom Third"}
	everyone := []string{"alice", "Alice Wang", "zed_stranger", "神秘人", "tom_third", "Tom Third"}
	notice := int64(7)
	myNodes := map[string]bool{"n1": true}
	req := func(from, to, status, by string, noticeID *int64) NodeGPURequest {
		r := NodeGPURequest{ID: 9, NodeID: "n1", NoticeID: noticeID, FromUsername: from, ToUsername: to, Status: status, RepliedBy: by, CreatedAt: now}
		if by != "" {
			at := now
			r.RepliedAt = &at
		}
		return r
	}
	type want struct {
		from, fromName, to, toName, by, byName string
		revealed, broadcast                    bool
	}
	for _, tc := range []struct {
		name     string
		me       string
		r        NodeGPURequest
		contacts peerContactSet
		want     want
	}{
		{"发出的广播，待处理", "alice", req("alice", "", "pending", "", nil), nil,
			want{"alice", "alice (Alice Wang)", "", "同节点广播", "", "", false, true}},
		{"针对陌生人的声明，待处理", "alice", req("alice", "zed_stranger", "pending", "", &notice), nil,
			want{"alice", "alice (Alice Wang)", "", "用卡声明发布者（匿名）", "", "", false, false}},
		{"针对陌生人的声明，被拒绝", "alice", req("alice", "zed_stranger", "declined", "zed_stranger", &notice), nil,
			want{"alice", "alice (Alice Wang)", "", "用卡声明发布者（匿名）", "", "同节点匿名成员", false, false}},
		{"针对声明，被接受（还没读到互见记录也可见）", "alice", req("alice", "zed_stranger", "accepted", "zed_stranger", &notice), nil,
			want{"alice", "alice (Alice Wang)", "zed_stranger", "zed_stranger (神秘人)", "zed_stranger", "zed_stranger (神秘人)", true, false}},
		{"发出的广播，被陌生人拒绝", "alice", req("alice", "", "declined", "tom_third", nil), nil,
			want{"alice", "alice (Alice Wang)", "", "同节点广播", "", "同节点匿名成员", false, true}},
		{"发出的广播，被接受", "alice", req("alice", "", "accepted", "tom_third", nil), nil,
			want{"alice", "alice (Alice Wang)", "", "同节点广播", "tom_third", "tom_third (Tom Third)", true, true}},
		{"发出的广播，本人撤回", "alice", req("alice", "", "cancelled", "alice", nil), nil,
			want{"alice", "alice (Alice Wang)", "", "同节点广播", "alice", "alice (Alice Wang)", false, true}},
		{"历史定向请求（没有声明）发给陌生人", "alice", req("alice", "zed_stranger", "pending", "", nil), nil,
			want{"alice", "alice (Alice Wang)", "", "同节点匿名成员", "", "", false, false}},
		{"收到陌生人针对我声明的请求", "zed_stranger", req("alice", "zed_stranger", "pending", "", &notice), nil,
			want{"", "同节点匿名同学", "zed_stranger", "zed_stranger (神秘人)", "", "", false, false}},
		{"我拒绝了陌生人的请求", "zed_stranger", req("alice", "zed_stranger", "declined", "zed_stranger", &notice), nil,
			want{"", "同节点匿名同学", "zed_stranger", "zed_stranger (神秘人)", "zed_stranger", "zed_stranger (神秘人)", false, false}},
		{"我接受了请求", "zed_stranger", req("alice", "zed_stranger", "accepted", "zed_stranger", &notice), nil,
			want{"alice", "alice (Alice Wang)", "zed_stranger", "zed_stranger (神秘人)", "zed_stranger", "zed_stranger (神秘人)", true, false}},
		{"收到已互见同学的广播", "zed_stranger", req("alice", "", "pending", "", nil), peerContactSet{"n1": {"alice": true}},
			want{"alice", "alice (Alice Wang)", "", "同节点广播", "", "", true, true}},
		{"互见只在对应节点生效", "zed_stranger", req("alice", "", "pending", "", nil), peerContactSet{"n2": {"alice": true}},
			want{"", "同节点匿名同学", "", "同节点广播", "", "", false, true}},
		{"第三方看别人之间已接受的广播", "tom_third", req("alice", "", "accepted", "zed_stranger", nil), nil,
			want{"", "同节点匿名同学", "", "同节点广播", "", "同节点匿名成员", false, true}},
		{"第三方只认识处理人", "tom_third", req("alice", "", "accepted", "zed_stranger", nil), peerContactSet{"n1": {"zed_stranger": true}},
			want{"", "同节点匿名同学", "", "同节点广播", "zed_stranger", "zed_stranger (神秘人)", false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decorateGPURequest(tc.r, tc.me, myNodes, names, tc.contacts)
			w := tc.want
			if got.FromUsername != w.from || got.FromDisplayName != w.fromName || got.ToUsername != w.to || got.ToDisplayName != w.toName ||
				got.RepliedBy != w.by || got.RepliedByDisplayName != w.byName || got.IdentityRevealed != w.revealed || got.IsBroadcast != w.broadcast {
				t.Fatalf("脱敏结果不正确：\n实际 from=%q/%q to=%q/%q by=%q/%q revealed=%v broadcast=%v\n期望 %+v",
					got.FromUsername, got.FromDisplayName, got.ToUsername, got.ToDisplayName, got.RepliedBy, got.RepliedByDisplayName,
					got.IdentityRevealed, got.IsBroadcast, w)
			}
			// 原文里只允许出现可见用户的用户名与姓名。
			visible := map[string]bool{}
			for _, u := range gpuRequestRevealedUsernames(tc.r, tc.me, tc.contacts) {
				visible[u] = true
				visible[names[u]] = true
			}
			hidden := []string{}
			for _, s := range everyone {
				if !visible[s] {
					hidden = append(hidden, s)
				}
			}
			wsAssertNoLeak(t, "约卡请求", wsMarshal(t, got), hidden...)
			// 操作标记按脱敏前的真实用户名计算。
			if got.IsOutgoing != (tc.r.FromUsername == tc.me) || got.CanRespond != gpuRequestCanRespond(tc.r, tc.me, myNodes) {
				t.Fatalf("操作标记不应受脱敏影响：%+v", got)
			}
		})
	}

	wsAssertKeys(t, "约卡请求", decorateGPURequest(req("alice", "", "pending", "", nil), "alice", myNodes, names, nil),
		"id", "node_id", "notice_id", "from_username", "from_display_name", "to_username", "to_display_name",
		"is_broadcast", "gpu_indices", "duration_hours", "message", "status", "reply_message",
		"replied_by", "replied_by_display_name", "replied_at", "created_at",
		"is_outgoing", "can_respond", "can_cancel", "identity_revealed",
	)
}

// wsPeerEnv：n1 上有 alice、zed_stranger、tom_third 三个互不认识的用户；alice 与 zed_stranger 也都在 n2 上。
func wsPeerEnv(t *testing.T) *wsEnv {
	e := newWSEnv(t)
	e.seedNode("n1", 4)
	e.seedNode("n2", 4)
	for _, m := range [][3]string{
		{"n1", "al_l", "alice"}, {"n1", "zs_l", "zed_stranger"}, {"n1", "tt_l", "tom_third"},
		{"n2", "al_l", "alice"}, {"n2", "zs_l", "zed_stranger"},
	} {
		e.fb.mapUser(m[0], m[1], m[2])
	}
	e.fb.realNames["alice"] = "Alice Wang"
	e.fb.realNames["zed_stranger"] = "神秘人"
	e.fb.realNames["tom_third"] = "Tom Third"
	return e
}

func (e *wsEnv) getRaw(user string, path string) string {
	e.t.Helper()
	w := e.do(wsCall{method: http.MethodGet, path: path, user: user})
	wsExpect(e.t, w, http.StatusOK, "")
	return w.Body.String()
}

func wsLiveNode(t *testing.T, raw string, nodeID string) UserLiveNode {
	t.Helper()
	var resp wsLiveResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("看板响应不是合法 JSON：%s", raw)
	}
	for _, n := range resp.Nodes {
		if n.NodeID == nodeID {
			return n
		}
	}
	t.Fatalf("看板里没有节点 %s：%s", nodeID, raw)
	return UserLiveNode{}
}

func wsRequestItems(t *testing.T, raw string) []NodeGPURequest {
	t.Helper()
	var resp wsRequestList
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("请求列表不是合法 JSON：%s", raw)
	}
	return resp.Items
}

func TestGPUCoordinationStaysDoubleBlindUntilAccepted(t *testing.T) {
	e := wsPeerEnv(t)
	alice, zed, tom := "alice", "zed_stranger", "tom_third"
	aliceSecrets := []string{alice, "Alice Wang"}
	zedSecrets := []string{zed, "神秘人"}
	tomSecrets := []string{tom, "Tom Third"}
	const live, list = "/api/user/nodes/live", "/api/user/nodes/gpu-requests"

	zedNotice := e.createNotice(zed, "n1", map[string]any{"gpu_indices": []int{2, 3}, "duration_hours": 6, "task_type": "训练"})
	zedNoticeN2 := e.createNotice(zed, "n2", map[string]any{"gpu_indices": []int{0}, "duration_hours": 6})
	if !zedNotice.IsMine || !zedNotice.IdentityRevealed || zedNotice.Username != zed {
		t.Fatalf("发布者看自己的声明应是实名：%+v", zedNotice)
	}

	// 1) 互见之前：看板原文里没有对方的用户名与姓名，声明匿名，同节点用户为空。
	raw := e.getRaw(alice, live)
	wsAssertNoLeak(t, "alice 的看板", raw, append(zedSecrets, tomSecrets...)...)
	n1 := wsLiveNode(t, raw, "n1")
	if len(n1.Notices) != 1 || n1.Notices[0].ID != zedNotice.ID || n1.Notices[0].Username != "" || n1.Notices[0].DisplayName != "同节点匿名成员" ||
		n1.Notices[0].IdentityRevealed || n1.Notices[0].IsMine || n1.Notices[0].TaskType != "训练" || len(n1.Peers) != 0 {
		t.Fatalf("互见前 n1 应匿名：%+v", n1)
	}
	wsAssertNoLeak(t, "tom 的看板", e.getRaw(tom, live), append(aliceSecrets, zedSecrets...)...)
	wsAssertNoLeak(t, "zed 的看板", e.getRaw(zed, live), append(aliceSecrets, tomSecrets...)...)

	// 2) 定向给陌生人：403；针对声明的匿名约卡：成功，但响应不透露发布者。
	w := e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-requests", user: alice, body: map[string]any{"to_username": zed}})
	wsExpect(t, w, http.StatusForbidden, "gpu_peer_not_revealed")
	w = e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n1/gpu-requests", user: alice, body: map[string]any{"notice_id": zedNotice.ID, "message": "想借两小时"}})
	wsExpect(t, w, http.StatusOK, "")
	wsAssertNoLeak(t, "发起约卡的响应", w.Body.String(), zedSecrets...)
	first := wsDecode[wsRequestResp](t, w).Request
	if first.ToUsername != "" || first.ToDisplayName != "用卡声明发布者（匿名）" || first.IdentityRevealed || first.IsBroadcast || !wsIntsEqual(first.GPUIndices, []int{2, 3}) {
		t.Fatalf("针对声明的请求应匿名：%+v", first)
	}

	// 3) 收到请求的一方也看不到发起人；第三方看不到这条请求。
	raw = e.getRaw(zed, list)
	wsAssertNoLeak(t, "zed 的请求列表", raw, append(aliceSecrets, tomSecrets...)...)
	items := wsRequestItems(t, raw)
	if len(items) != 1 || items[0].FromUsername != "" || items[0].FromDisplayName != "同节点匿名同学" || items[0].IdentityRevealed ||
		!items[0].CanRespond || items[0].ToUsername != zed || items[0].Message != "想借两小时" {
		t.Fatalf("zed 收到的请求应匿名：%+v", items)
	}
	if got := wsRequestItems(t, e.getRaw(tom, list)); len(got) != 0 {
		t.Fatalf("针对 zed 声明的请求不应出现在 tom 的列表里：%+v", got)
	}

	// 4) 拒绝：不产生互见，双方仍匿名。
	w = e.respond(zed, first.ID, "decline", "这周不行")
	wsExpect(t, w, http.StatusOK, "")
	wsAssertNoLeak(t, "拒绝的响应", w.Body.String(), aliceSecrets...)
	if got := wsDecode[wsRequestResp](t, w).Request; got.Status != "declined" || got.FromUsername != "" || got.IdentityRevealed || got.RepliedBy != zed {
		t.Fatalf("拒绝后 zed 看到的发起人仍应匿名：%+v", got)
	}
	if rows := e.fb.contactRows(); len(rows) != 0 {
		t.Fatalf("拒绝不应写入互见记录：%+v", rows)
	}
	raw = e.getRaw(alice, list)
	wsAssertNoLeak(t, "alice 的请求列表（被拒绝后）", raw, zedSecrets...)
	if items := wsRequestItems(t, raw); len(items) != 1 || items[0].Status != "declined" || items[0].RepliedBy != "" ||
		items[0].RepliedByDisplayName != "同节点匿名成员" || items[0].ReplyMessage != "这周不行" || items[0].IdentityRevealed {
		t.Fatalf("被陌生人拒绝后，处理人应匿名：%+v", items)
	}
	wsAssertNoLeak(t, "alice 的看板（被拒绝后）", e.getRaw(alice, live), zedSecrets...)
	wsAssertNoLeak(t, "zed 的请求列表（拒绝后）", e.getRaw(zed, list), aliceSecrets...)

	// 5) 再约一次并被接受：同一操作里写入 (n1, alice, zed_stranger)，响应里双方实名。
	second := e.createRequest(alice, "n1", map[string]any{"notice_id": zedNotice.ID})
	e.clock.Advance(time.Minute)
	w = e.respond(zed, second.ID, "accept", "可以，下午用")
	wsExpect(t, w, http.StatusOK, "")
	got := wsDecode[wsRequestResp](t, w).Request
	if got.Status != "accepted" || !got.IdentityRevealed || got.FromUsername != alice || got.FromDisplayName != "alice (Alice Wang)" ||
		got.RepliedBy != zed || got.RepliedByDisplayName != "zed_stranger (神秘人)" || got.ToUsername != zed {
		t.Fatalf("接受后双方应实名：%+v", got)
	}
	rows := e.fb.contactRows()
	if len(rows) != 1 || rows[0].NodeID != "n1" || rows[0].UserA != alice || rows[0].UserB != zed ||
		rows[0].RevealedByRequestID == nil || *rows[0].RevealedByRequestID != second.ID || !rows[0].RevealedAt.Equal(e.clock.Now()) {
		t.Fatalf("接受后应只在 n1 上写入一条互见记录：%+v", rows)
	}

	// 6) 互见之后：n1 上的声明、同节点用户、请求列表都实名；n2 上仍互相匿名。
	raw = e.getRaw(alice, live)
	n1 = wsLiveNode(t, raw, "n1")
	if n := n1.Notices[0]; n.Username != zed || n.DisplayName != "zed_stranger (神秘人)" || !n.IdentityRevealed || n.IsMine {
		t.Fatalf("互见后 n1 上 zed 的声明应实名：%+v", n)
	}
	if len(n1.Peers) != 1 || n1.Peers[0] != (UserLivePeer{Username: zed, DisplayName: "zed_stranger (神秘人)"}) {
		t.Fatalf("互见后 n1 的同节点用户应包含 zed：%+v", n1.Peers)
	}
	n2 := wsLiveNode(t, raw, "n2")
	wsAssertNoLeak(t, "alice 看板里的 n2", wsMarshal(t, n2), zedSecrets...)
	if len(n2.Notices) != 1 || n2.Notices[0].ID != zedNoticeN2.ID || n2.Notices[0].IdentityRevealed || len(n2.Peers) != 0 {
		t.Fatalf("n2 上仍应匿名：%+v", n2)
	}
	zn1 := wsLiveNode(t, e.getRaw(zed, live), "n1")
	if len(zn1.Peers) != 1 || zn1.Peers[0] != (UserLivePeer{Username: alice, DisplayName: "alice (Alice Wang)"}) {
		t.Fatalf("zed 在 n1 上应看到 alice：%+v", zn1.Peers)
	}
	for _, it := range wsRequestItems(t, e.getRaw(alice, list)) {
		if !it.IdentityRevealed || it.ToUsername != zed || it.RepliedBy != zed || it.RepliedByDisplayName != "zed_stranger (神秘人)" {
			t.Fatalf("互见后 alice 的两条请求都应实名（含之前被拒绝的那条）：%+v", it)
		}
	}
	for _, it := range wsRequestItems(t, e.getRaw(zed, list)) {
		if !it.IdentityRevealed || it.FromUsername != alice || it.FromDisplayName != "alice (Alice Wang)" {
			t.Fatalf("互见后 zed 看到的请求应实名：%+v", it)
		}
	}

	// 7) 互见后可以在 n1 上定向约卡，但在 n2 上不行。
	direct := e.createRequest(alice, "n1", map[string]any{"to_username": zed})
	if !direct.IdentityRevealed || direct.ToUsername != zed || direct.ToDisplayName != "zed_stranger (神秘人)" || direct.IsBroadcast {
		t.Fatalf("互见后的定向请求应实名：%+v", direct)
	}
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/user/nodes/n2/gpu-requests", user: alice, body: map[string]any{"to_username": zed}}), http.StatusForbidden, "gpu_peer_not_revealed")

	// 8) 第三方 tom 自始至终看不到两人。
	wsAssertNoLeak(t, "tom 的看板（互见后）", e.getRaw(tom, live), append(aliceSecrets, zedSecrets...)...)
	wsAssertNoLeak(t, "tom 的请求列表（互见后）", e.getRaw(tom, list), append(aliceSecrets, zedSecrets...)...)
}

func TestGPUBroadcastAcceptanceRevealsOnlyTheTwoParties(t *testing.T) {
	e := wsPeerEnv(t)
	alice, zed, tom := "alice", "zed_stranger", "tom_third"
	aliceSecrets := []string{alice, "Alice Wang"}
	zedSecrets := []string{zed, "神秘人"}
	tomSecrets := []string{tom, "Tom Third"}
	const list = "/api/user/nodes/gpu-requests"

	b1 := e.createRequest(alice, "n1", map[string]any{"message": "谁有空卡"})
	for _, viewer := range []string{zed, tom} {
		raw := e.getRaw(viewer, list)
		wsAssertNoLeak(t, viewer+" 的请求列表", raw, aliceSecrets...)
		items := wsRequestItems(t, raw)
		if len(items) != 1 || items[0].FromUsername != "" || items[0].FromDisplayName != "同节点匿名同学" || !items[0].IsBroadcast ||
			items[0].ToDisplayName != "同节点广播" || !items[0].CanRespond || items[0].IdentityRevealed {
			t.Fatalf("%s 收到的广播应匿名：%+v", viewer, items)
		}
	}

	w := e.respond(zed, b1.ID, "accept", "")
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsRequestResp](t, w).Request; !got.IdentityRevealed || got.FromUsername != alice || got.RepliedBy != zed {
		t.Fatalf("接受广播后双方应实名：%+v", got)
	}
	// 第三方 tom：既看不到发起人，也看不到处理人。
	raw := e.getRaw(tom, list)
	wsAssertNoLeak(t, "tom 的请求列表", raw, append(aliceSecrets, zedSecrets...)...)
	if items := wsRequestItems(t, raw); len(items) != 1 || items[0].FromUsername != "" || items[0].RepliedBy != "" ||
		items[0].RepliedByDisplayName != "同节点匿名成员" || items[0].IdentityRevealed || items[0].CanRespond || items[0].Status != "accepted" {
		t.Fatalf("第三方看到的已接受广播应完全匿名：%+v", items)
	}
	raw = e.getRaw(alice, list)
	if items := wsRequestItems(t, raw); len(items) != 1 || !items[0].IdentityRevealed || items[0].RepliedBy != zed ||
		items[0].RepliedByDisplayName != "zed_stranger (神秘人)" || items[0].ToUsername != "" || items[0].ToDisplayName != "同节点广播" {
		t.Fatalf("发起人应看到接受广播的人：%+v", items)
	}
	wsAssertNoLeak(t, "alice 的请求列表", raw, tomSecrets...)

	// 被陌生人拒绝的广播：发起人看不到拒绝的人，也不产生互见。
	b2 := e.createRequest(alice, "n1", map[string]any{})
	wsExpect(t, e.respond(tom, b2.ID, "decline", "没有"), http.StatusOK, "")
	raw = e.getRaw(alice, list)
	wsAssertNoLeak(t, "alice 的请求列表（被拒绝后）", raw, tomSecrets...)
	for _, it := range wsRequestItems(t, raw) {
		if it.ID == b2.ID && (it.RepliedBy != "" || it.RepliedByDisplayName != "同节点匿名成员" || it.IdentityRevealed || it.Status != "declined") {
			t.Fatalf("被陌生人拒绝的广播，处理人应匿名：%+v", it)
		}
	}
	if rows := e.fb.contactRows(); len(rows) != 1 || rows[0].UserA != alice || rows[0].UserB != zed || rows[0].NodeID != "n1" {
		t.Fatalf("只应有 alice 与 zed 在 n1 上的互见记录：%+v", rows)
	}
	wsAssertNoLeak(t, "tom 的看板", e.getRaw(tom, "/api/user/nodes/live"), append(aliceSecrets, zedSecrets...)...)
}

// ---------- 积分申请 ----------

func TestPointsRequestCreateValidation(t *testing.T) {
	e := newWSEnv(t)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.mapUser("n1", "bob_l", "bob")
	e.fb.mapUser("n9", "erin_l", "erin")
	path := "/api/user/points-requests"
	reason := "跑大模型实验"

	for _, tc := range []struct {
		name   string
		body   map[string]any
		reason string
	}{
		{"额度低于 1", map[string]any{"requested_amount": 0.5, "reason": reason}, "invalid_amount"},
		{"额度为 0", map[string]any{"requested_amount": 0, "reason": reason}, "invalid_amount"},
		{"额度为负", map[string]any{"requested_amount": -5, "reason": reason}, "invalid_amount"},
		{"额度超过 100000", map[string]any{"requested_amount": 100000.5, "reason": reason}, "invalid_amount"},
		{"理由为空", map[string]any{"requested_amount": 10, "reason": "   "}, "invalid_reason"},
		{"理由超过 400 字", map[string]any{"requested_amount": 10, "reason": strings.Repeat("积", 401)}, "invalid_reason"},
		{"不支持的积分类型", map[string]any{"points_type": "carryover", "requested_amount": 10, "reason": reason}, "invalid_points_type"},
		{"专属积分缺少节点", map[string]any{"points_type": "node_exclusive", "requested_amount": 10, "reason": reason}, "invalid_node"},
		{"专属积分节点未绑定", map[string]any{"points_type": "node_exclusive", "node_id": "n9", "requested_amount": 10, "reason": reason}, "node_not_mapped"},
	} {
		w := e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: tc.body})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.reason) {
			t.Fatalf("%s：期望 400 %s，实际 %d：%s", tc.name, tc.reason, w.Code, w.Body.String())
		}
	}
	if len(e.fb.points) != 0 {
		t.Fatalf("校验失败时不应写入：%+v", e.fb.points)
	}

	item := e.createPoints("alice", map[string]any{
		"requested_amount": 1, "node_id": "n1", "category": strings.Repeat("类", 50), "reason": strings.Repeat("积", 400),
	})
	if item.PointsType != "general" || item.NodeID != "" || item.Status != "pending" || item.RequestedAmount != 1 || item.ApprovedAmount != nil || item.ReviewedAt != nil {
		t.Fatalf("通用积分申请结果不正确：%+v", item)
	}
	if utf8.RuneCountInString(item.Category) != pointsRequestCategoryMaxRunes || utf8.RuneCountInString(item.Reason) != 400 {
		t.Fatalf("category 应截断到 40 字、reason 原样保留：%d %d", utf8.RuneCountInString(item.Category), utf8.RuneCountInString(item.Reason))
	}
	w := e.do(wsCall{method: http.MethodPost, path: path, user: "alice", body: map[string]any{"points_type": "node_exclusive", "node_id": "n1", "requested_amount": 10, "reason": reason}})
	wsExpect(t, w, http.StatusConflict, "points_request_pending_exists")

	exclusive := e.createPoints("bob", map[string]any{"points_type": "node_exclusive", "node_id": "n1", "requested_amount": 100000, "reason": reason})
	if exclusive.PointsType != "node_exclusive" || exclusive.NodeID != "n1" || exclusive.RequestedAmount != 100000 {
		t.Fatalf("节点专属积分申请结果不正确：%+v", exclusive)
	}

	w = e.do(wsCall{method: http.MethodGet, path: path, user: "alice"})
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[struct {
		Items []PointsRequest `json:"items"`
	}](t, w); len(got.Items) != 1 || got.Items[0].RequestID != item.RequestID {
		t.Fatalf("只能看到自己的申请：%s", w.Body.String())
	}
	w = e.do(wsCall{method: http.MethodGet, path: path, user: "carol"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("没有申请时应返回空数组：%d %s", w.Code, w.Body.String())
	}
}

func TestPointsRequestApprovalCreditsBalance(t *testing.T) {
	e := newWSEnv(t)
	for _, u := range []string{"alice", "bob", "carol"} {
		e.fb.mapUser("n1", u+"_l", u)
		e.fb.general[u] = 100
	}
	approve := func(id int64, body any, user, role string, perms uint32) *httptest.ResponseRecorder {
		return e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/admin/points-requests/%d/approve", id), user: user, role: role, perms: perms, body: body})
	}

	// 通用积分：不带请求体按申请额度通过。
	req := e.createPoints("alice", map[string]any{"requested_amount": 50, "reason": "跑实验"})
	e.clock.Advance(time.Hour)
	w := approve(req.RequestID, nil, "root", "admin", 0)
	wsExpect(t, w, http.StatusOK, "")
	got := wsDecode[wsPointsResp](t, w)
	if !got.OK || got.Item.Status != "approved" || got.Item.ApprovedAmount == nil || *got.Item.ApprovedAmount != 50 || got.Item.ReviewedBy != "root" || got.Item.ReviewedAt == nil || !got.Item.ReviewedAt.Equal(e.clock.Now()) {
		t.Fatalf("通过结果不正确：%s", w.Body.String())
	}
	wantReason := fmt.Sprintf("积分申请 #%d 通过", req.RequestID)
	if len(e.fb.ledger) != 1 || e.fb.ledger[0] != (wsLedgerEntry{Username: "alice", Scope: "general", Amount: 50, Method: "points_adjust_plus", Reason: wantReason, UpdatedBy: "root"}) {
		t.Fatalf("积分记录不正确：%+v", e.fb.ledger)
	}
	if e.fb.general["alice"] != 150 || len(e.fb.refreshed) != 1 || e.fb.refreshed[0] != "alice" {
		t.Fatalf("余额应加到 150 并重算限制：balance=%.2f refreshed=%v", e.fb.general["alice"], e.fb.refreshed)
	}
	wsExpect(t, approve(req.RequestID, nil, "root", "admin", 0), http.StatusConflict, "points_request_not_pending")
	if len(e.fb.ledger) != 1 || e.fb.general["alice"] != 150 {
		t.Fatal("重复审批不能重复加分")
	}

	// 节点专属积分：审批人改额度并写备注，由有“积分用户管理”权限的高级用户审批。
	ex := e.createPoints("bob", map[string]any{"points_type": "node_exclusive", "node_id": "n1", "requested_amount": 80, "reason": "独占节点跑数据"})
	w = approve(ex.RequestID, map[string]any{"approved_amount": 30, "review_note": "  先批 30  "}, "pu", "power_user", permPointsUsers)
	wsExpect(t, w, http.StatusOK, "")
	got = wsDecode[wsPointsResp](t, w)
	if *got.Item.ApprovedAmount != 30 || got.Item.ReviewNote != "先批 30" || got.Item.ReviewedBy != "pu" {
		t.Fatalf("专属积分通过结果不正确：%s", w.Body.String())
	}
	last := e.fb.ledger[len(e.fb.ledger)-1]
	if last != (wsLedgerEntry{Username: "bob", Scope: "node_exclusive", NodeID: "n1", Amount: 30, Method: "points_adjust_node_plus", Reason: fmt.Sprintf("积分申请 #%d 通过：先批 30", ex.RequestID), UpdatedBy: "pu"}) {
		t.Fatalf("专属积分记录不正确：%+v", last)
	}
	if e.fb.nodeExcl["bob|n1"] != 30 || e.fb.general["bob"] != 100 {
		t.Fatalf("应只加到节点专属积分：excl=%.2f general=%.2f", e.fb.nodeExcl["bob|n1"], e.fb.general["bob"])
	}

	// approved_amount <= 0 视为未填写，超过上限拒绝。
	c := e.createPoints("carol", map[string]any{"requested_amount": 20, "reason": "补发"})
	wsExpect(t, approve(c.RequestID, map[string]any{"approved_amount": 100001}, "root", "admin", 0), http.StatusBadRequest, "invalid_amount")
	wsExpect(t, approve(c.RequestID, "{bad json", "root", "admin", 0), http.StatusBadRequest, "")
	w = approve(c.RequestID, map[string]any{"approved_amount": -3}, "root", "admin", 0)
	wsExpect(t, w, http.StatusOK, "")
	if got := wsDecode[wsPointsResp](t, w); *got.Item.ApprovedAmount != 20 || e.fb.general["carol"] != 120 {
		t.Fatalf("approved_amount<=0 应按申请额度：%s", w.Body.String())
	}
	wsExpect(t, approve(99999, nil, "root", "admin", 0), http.StatusNotFound, "not_found")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: "/api/admin/points-requests/x/approve", user: "root", role: "admin"}), http.StatusBadRequest, "")

	// 申请人账号已不存在：整体回滚，申请保持待审批。
	e.fb.points = append(e.fb.points, PointsRequest{RequestID: 777, Username: "ghost", PointsType: "general", RequestedAmount: 10, Reason: "x", Status: "pending", CreatedAt: e.clock.Now()})
	ledgerBefore := len(e.fb.ledger)
	wsExpect(t, approve(777, nil, "root", "admin", 0), http.StatusConflict, "points_request_account_missing")
	if e.fb.points[len(e.fb.points)-1].Status != "pending" || len(e.fb.ledger) != ledgerBefore {
		t.Fatal("账号不存在时不能改状态或加分")
	}
}

func TestPointsRequestRejectRequiresNoteAndUpdatesStatus(t *testing.T) {
	e := newWSEnv(t)
	e.fb.mapUser("n1", "alice_l", "alice")
	req := e.createPoints("alice", map[string]any{"requested_amount": 500, "reason": "想多跑几组"})
	reject := func(body any) *httptest.ResponseRecorder {
		return e.adminCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/reject", req.RequestID), body)
	}

	wsExpect(t, reject(nil), http.StatusBadRequest, "invalid_review_note")
	wsExpect(t, reject(map[string]any{"review_note": "   "}), http.StatusBadRequest, "invalid_review_note")
	w := reject(map[string]any{"review_note": "额度过高，请拆分后再申请"})
	wsExpect(t, w, http.StatusOK, "")
	got := wsDecode[wsPointsResp](t, w)
	if !got.OK || got.Item.Status != "rejected" || got.Item.ReviewNote != "额度过高，请拆分后再申请" || got.Item.ReviewedBy != "root" || got.Item.ReviewedAt == nil || got.Item.ApprovedAmount != nil {
		t.Fatalf("驳回结果不正确：%s", w.Body.String())
	}
	if len(e.fb.ledger) != 0 || len(e.fb.refreshed) != 0 {
		t.Fatal("驳回不能加分")
	}
	wsExpect(t, reject(map[string]any{"review_note": "再驳回一次"}), http.StatusConflict, "points_request_not_pending")
	wsExpect(t, e.adminCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/approve", req.RequestID), nil), http.StatusConflict, "points_request_not_pending")

	// 驳回后可以重新提交。
	e.createPoints("alice", map[string]any{"requested_amount": 200, "reason": "拆分后的第一部分"})
}

func TestPointsRequestReviewPermissions(t *testing.T) {
	e := newWSEnv(t)
	e.fb.mapUser("n1", "alice_l", "alice")
	e.fb.accounts["pu"] = true
	list := func(user, role string, perms uint32) *httptest.ResponseRecorder {
		return e.do(wsCall{method: http.MethodGet, path: "/api/admin/points-requests", user: user, role: role, perms: perms})
	}

	wsExpect(t, list("alice", "user", permAnyPoints|permReviewRequests), http.StatusForbidden, "")
	wsExpect(t, list("pu", "power_user", permReviewRequests|permPointsRecords|permPointsBatchAll|permManagePoints), http.StatusForbidden, "")
	wsExpect(t, list("pu", "power_user", permPointsUsers), http.StatusOK, "")
	wsExpect(t, list("root", "admin", 0), http.StatusOK, "")
	req := e.createPoints("alice", map[string]any{"requested_amount": 10, "reason": "x"})
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/admin/points-requests/%d/approve", req.RequestID), user: "pu", role: "power_user", perms: permPointsRecords}), http.StatusForbidden, "")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/admin/points-requests/%d/reject", req.RequestID), user: "alice", role: "user", body: map[string]any{"review_note": "自己驳回"}}), http.StatusForbidden, "")

	// 不能审批自己提交的申请。
	own := e.createPoints("pu", map[string]any{"requested_amount": 10, "reason": "自己也要用卡"})
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/admin/points-requests/%d/approve", own.RequestID), user: "pu", role: "power_user", perms: permPointsUsers}), http.StatusForbidden, "points_request_self_review")
	wsExpect(t, e.do(wsCall{method: http.MethodPost, path: fmt.Sprintf("/api/admin/points-requests/%d/reject", own.RequestID), user: "pu", role: "power_user", perms: permPointsUsers, body: map[string]any{"review_note": "x"}}), http.StatusForbidden, "points_request_self_review")

	// 导航待办数：审核权限或积分申请审批权限之一即可访问。
	for _, tc := range []struct {
		role  string
		perms uint32
		code  int
	}{
		{"user", permAnyPoints | permReviewRequests, http.StatusForbidden},
		{"power_user", permPointsRecords | permPointsMonthly, http.StatusForbidden},
		{"power_user", permReviewRequests, http.StatusOK},
		{"power_user", permPointsUsers, http.StatusOK},
		{"admin", 0, http.StatusOK},
	} {
		w := e.do(wsCall{method: http.MethodGet, path: "/api/admin/navigation-gate", user: "x", role: tc.role, perms: tc.perms})
		if w.Code != tc.code {
			t.Fatalf("role=%s perms=%d 访问导航待办数应为 %d，实际 %d", tc.role, tc.perms, tc.code, w.Code)
		}
	}
}

func TestAdminPointsRequestsListFiltersAndEnriches(t *testing.T) {
	e := newWSEnv(t)
	for _, u := range []string{"alice", "bob", "carol"} {
		e.fb.mapUser("n1", u+"_l", u)
	}
	e.fb.realNames["alice"] = "Alice"
	e.fb.studentIDs["alice"] = "SID001"
	e.fb.advisors["alice"] = "王老师"
	e.fb.general["alice"] = 42.5
	a := e.createPoints("alice", map[string]any{"requested_amount": 10, "reason": "a"})
	e.clock.Advance(time.Minute)
	b := e.createPoints("bob", map[string]any{"requested_amount": 10, "reason": "b"})
	e.clock.Advance(time.Minute)
	c := e.createPoints("carol", map[string]any{"requested_amount": 10, "reason": "c"})
	wsExpect(t, e.adminCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/approve", b.RequestID), nil), http.StatusOK, "")
	wsExpect(t, e.adminCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/reject", c.RequestID), map[string]any{"review_note": "no"}), http.StatusOK, "")

	type listResp struct {
		Items []PointsRequestReviewItem `json:"items"`
	}
	for _, tc := range []struct {
		query string
		want  []int64
	}{
		{"", []int64{c.RequestID, b.RequestID, a.RequestID}},
		{"?status=all", []int64{c.RequestID, b.RequestID, a.RequestID}},
		{"?status=pending", []int64{a.RequestID}},
		{"?status=approved", []int64{b.RequestID}},
		{"?status=rejected", []int64{c.RequestID}},
	} {
		w := e.adminCall(http.MethodGet, "/api/admin/points-requests"+tc.query, nil)
		wsExpect(t, w, http.StatusOK, "")
		got := wsDecode[listResp](t, w)
		ids := make([]int64, 0, len(got.Items))
		for _, it := range got.Items {
			ids = append(ids, it.RequestID)
		}
		if fmt.Sprint(ids) != fmt.Sprint(tc.want) {
			t.Fatalf("status 过滤 %q：期望 %v，实际 %v", tc.query, tc.want, ids)
		}
	}
	wsExpect(t, e.adminCall(http.MethodGet, "/api/admin/points-requests?status=bogus", nil), http.StatusBadRequest, "invalid_status")

	w := e.adminCall(http.MethodGet, "/api/admin/points-requests?status=pending", nil)
	for _, frag := range []string{`"real_name":"Alice"`, `"student_id":"SID001"`, `"advisor":"王老师"`, `"current_general_balance":42.5`, `"request_id":`, `"requested_amount":10`} {
		if !strings.Contains(w.Body.String(), frag) {
			t.Fatalf("审批列表缺少 %s：%s", frag, w.Body.String())
		}
	}
}

// ---------- 真实路由表 ----------

// TestUserWorkspaceRoutesOnRealRouter 走 RouterWeb：用户接口挂在 authSession 后面（无会话 401），
// 审批接口挂在 authAdmin 后面，admin_token 可直达处理器（审批人记为 admin）。
func TestUserWorkspaceRoutesOnRealRouter(t *testing.T) {
	e := newWSEnv(t)
	r := e.s.RouterWeb()
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/user/nodes/live"},
		{http.MethodGet, "/api/user/nodes/gpu-requests"},
		{http.MethodPost, "/api/user/nodes/gpu-requests/1/respond"},
		{http.MethodPost, "/api/user/nodes/n1/gpu-notices"},
		{http.MethodPost, "/api/user/nodes/n1/gpu-notices/1/release"},
		{http.MethodPost, "/api/user/nodes/n1/gpu-notices/1/extend"},
		{http.MethodPost, "/api/user/nodes/n1/gpu-requests"},
		{http.MethodGet, "/api/user/points-requests"},
		{http.MethodPost, "/api/user/points-requests"},
		{http.MethodGet, "/api/admin/points-requests"},
		{http.MethodPost, "/api/admin/points-requests/1/approve"},
		{http.MethodPost, "/api/admin/points-requests/1/reject"},
		{http.MethodGet, "/api/admin/navigation-summary"},
	} {
		for _, cookie := range []string{"", "forged.payload"} {
			call := wsCall{method: rt.method, path: rt.path, body: map[string]any{}}
			if cookie != "" {
				call.header = map[string]string{"Cookie": sessionCookieName + "=" + cookie}
			}
			if w := doWSCall(t, r, call); w.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s（cookie=%q）应返回 401，实际 %d：%s", rt.method, rt.path, cookie, w.Code, w.Body.String())
			}
		}
	}

	e.fb.accounts["alice"] = true
	e.fb.points = []PointsRequest{{RequestID: 5, Username: "alice", PointsType: "general", RequestedAmount: 12, Reason: "x", Status: "pending", CreatedAt: e.clock.Now()}}
	token := map[string]string{"Authorization": "Bearer " + wsTestAdminToken}
	w := doWSCall(t, r, wsCall{method: http.MethodGet, path: "/api/admin/points-requests?status=pending", header: token})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"request_id":5`) {
		t.Fatalf("admin_token 列表应返回 200：%d %s", w.Code, w.Body.String())
	}
	w = doWSCall(t, r, wsCall{method: http.MethodPost, path: "/api/admin/points-requests/5/approve", header: token})
	if w.Code != http.StatusOK {
		t.Fatalf("admin_token 审批应返回 200：%d %s", w.Code, w.Body.String())
	}
	if got := wsDecode[wsPointsResp](t, w); got.Item.ReviewedBy != "admin" || e.fb.general["alice"] != 12 {
		t.Fatalf("admin_token 审批人应记为 admin 并加分：%s balance=%.2f", w.Body.String(), e.fb.general["alice"])
	}
}

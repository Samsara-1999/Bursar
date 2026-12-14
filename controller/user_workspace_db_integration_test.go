package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// 用真实 PostgreSQL、真实 RouterWeb（authSession / authAdmin / CSRF）验证 user_workspace_store.go 的 SQL：
// 看板只读查询、占卡声明上限与改期、约卡限流与回应、同节点双向匿名与接受后的身份互见（node_peer_contacts），
// 积分申请的单条待审批约束与审批加分，导航待办数，以及账号改名 / 删除时四张表的同步。
// 需要 GPUOPS_TEST_DATABASE_URL。

const (
	wsIntegrationAuthSecret = "ws-integration-auth-secret-0123456789"
	wsIntegrationAdminToken = "ws-integration-admin-token-value"
)

type wsIntegration struct {
	*integrationEnv
	web *gin.Engine
}

type wsAuth struct {
	cookie string
	csrf   string
	bearer string
}

func newWSIntegration(t *testing.T) *wsIntegration {
	t.Helper()
	e := newIntegrationEnv(t)
	cfg := e.server.cfg
	cfg.AuthSecret = wsIntegrationAuthSecret
	cfg.SessionHours = 1
	cfg.AdminToken = wsIntegrationAdminToken
	return &wsIntegration{integrationEnv: e, web: NewServer(cfg, e.store).RouterWeb()}
}

func wsIntegrationCleanup(store *Store, username string) {
	for _, q := range []string{
		`DELETE FROM node_gpu_notices WHERE username=$1`,
		`DELETE FROM node_gpu_requests WHERE from_username=$1 OR to_username=$1 OR replied_by=$1`,
		`DELETE FROM node_peer_contacts WHERE user_a=$1 OR user_b=$1`,
		`DELETE FROM points_requests WHERE username=$1`,
		`DELETE FROM recharge_records WHERE username=$1`,
		`DELETE FROM user_node_exclusive_points WHERE username=$1`,
		`DELETE FROM user_node_accounts WHERE billing_username=$1`,
		`DELETE FROM profile_change_requests WHERE billing_username=$1 OR old_username=$1 OR new_username=$1`,
		`DELETE FROM users WHERE username=$1`,
		`DELETE FROM user_accounts WHERE username=$1`,
		`DELETE FROM power_users WHERE username=$1`,
	} {
		_, _ = store.db.Exec(q, username)
	}
}

func (w *wsIntegration) sessionFor(username string, role string) wsAuth {
	w.t.Helper()
	nonce := "nonce-" + username
	token, err := signSession(wsIntegrationAuthSecret, sessionPayload{Username: username, Role: role, ExpUnix: time.Now().Add(time.Hour).Unix(), Nonce: nonce})
	if err != nil {
		w.t.Fatal(err)
	}
	return wsAuth{cookie: token, csrf: nonce}
}

func (w *wsIntegration) platformUser(prefix string, realName string) (string, wsAuth) {
	w.t.Helper()
	username := prefix + w.suffix
	if _, err := w.store.db.Exec(`
INSERT INTO user_accounts(username, email, password_hash, real_name, student_id, advisor, expected_graduation_year, phone)
VALUES ($1, $2, 'x', $3, $4, '测试导师', 2030, '13800000000')`, username, username+"@example.com", realName, "SID-"+username); err != nil {
		w.t.Fatalf("插入平台账号 %s 失败：%v", username, err)
	}
	w.t.Cleanup(func() { wsIntegrationCleanup(w.store, username) })
	return username, w.sessionFor(username, "user")
}

func (w *wsIntegration) powerUser(prefix string, canPointsUsers bool, canReview bool) (string, wsAuth) {
	w.t.Helper()
	username := prefix + w.suffix
	if _, err := w.store.db.Exec(`INSERT INTO power_users(username, password_hash, can_points_users, can_review_requests) VALUES ($1, 'x', $2, $3)`, username, canPointsUsers, canReview); err != nil {
		w.t.Fatalf("插入高级用户 %s 失败：%v", username, err)
	}
	w.t.Cleanup(func() { wsIntegrationCleanup(w.store, username) })
	return username, w.sessionFor(username, "power_user")
}

func (w *wsIntegration) mapNode(nodeID string, local string, billing string) {
	w.t.Helper()
	if _, err := w.store.db.Exec(`INSERT INTO user_node_accounts(node_id, local_username, billing_username) VALUES ($1, $2, $3)`, nodeID, local, billing); err != nil {
		w.t.Fatalf("插入节点映射失败：%v", err)
	}
}

// seedNodeMetrics 经真实 /api/metrics 上报一次，生成 nodes / node_monitor_status / node_runtime_snapshots。
// 其中 IP、MAC、系统版本、GPU UUID、SSH 名单都是不允许出现在用户看板里的哨兵值。
func (w *wsIntegration) seedNodeMetrics(nodeID string) {
	w.t.Helper()
	data := w.report(nodeID, "ws-r1-"+nodeID, "ws-sess-"+nodeID, time.Now())
	data.Users = []UserProcess{}
	data.CPUModel, data.CPUCount = "Xeon Gold", 64
	data.GPUModel, data.GPUCount = "A100", 4
	data.MonitorMetricsAvailable = true
	data.HostCPUPercent, data.HostMemoryTotalMB, data.HostMemoryUsedMB = 12.5, 512000, 128000
	data.GPUDevices = []GPUDeviceStatus{
		{Index: 0, UUID: "GPU-SECRET-0", BusID: "SECRET-BUS", Name: "A100", MemoryUsedMB: 10, MemoryTotalMB: 81920},
		{Index: 1, UUID: "GPU-SECRET-1", Name: "A100", UtilizationPct: 90, MemoryUsedMB: 40000, MemoryTotalMB: 81920, ComputeProcesses: 1},
		{Index: 2, UUID: "GPU-SECRET-2", Name: "A100", MemoryUsedMB: 10, MemoryTotalMB: 81920},
		{Index: 3, UUID: "GPU-SECRET-3", Name: "A100", MemoryUsedMB: 10, MemoryTotalMB: 81920},
	}
	data.DiskTotalGB, data.DiskUsedGB = 1000, 250
	data.NodeIP, data.NodeMAC = "10.20.30.40", "aa:bb:cc:dd:ee:ff"
	data.OSVersion, data.KernelVersion, data.AgentVersion = "Ubuntu-SECRET-OS", "6.8.0-SECRET", "agent-SECRET-VER"
	data.SSHUsers = []string{"secret_ssh_user"}
	if code, body := w.post(data); code != http.StatusOK {
		w.t.Fatalf("上报节点指标失败：%d %s", code, body)
	}
}

func (w *wsIntegration) call(method string, path string, auth wsAuth, body any) (int, []byte) {
	w.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			w.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if auth.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+auth.bearer)
	}
	if auth.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: auth.cookie})
	}
	if auth.csrf != "" {
		req.Header.Set("X-CSRF-Token", auth.csrf)
	}
	rec := httptest.NewRecorder()
	w.web.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// mustCall 断言状态码（reason 非空时一并断言 reason），并把响应解到 out（可为 nil）。
func (w *wsIntegration) mustCall(method string, path string, auth wsAuth, body any, wantCode int, wantReason string, out any) {
	w.t.Helper()
	code, raw := w.call(method, path, auth, body)
	if code != wantCode {
		w.t.Fatalf("%s %s：期望 %d，实际 %d：%s", method, path, wantCode, code, raw)
	}
	if wantReason != "" {
		var errBody map[string]any
		_ = json.Unmarshal(raw, &errBody)
		if got, _ := errBody["reason"].(string); got != wantReason {
			w.t.Fatalf("%s %s：期望 reason=%q，实际 %s", method, path, wantReason, raw)
		}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			w.t.Fatalf("%s %s：响应不是合法 JSON：%s", method, path, raw)
		}
	}
}

func TestUserWorkspaceIntegrationLiveBoardAndNotices(t *testing.T) {
	w := newWSIntegration(t)
	node := "it-wsn-" + w.suffix
	alice, aliceAuth := w.platformUser("itwsa", "爱丽丝")
	bob, bobAuth := w.platformUser("itwsb", "Bob Li")
	_, carolAuth := w.platformUser("itwsc", "")
	w.mapNode(node, "la"+w.suffix, alice)
	w.mapNode(node, "lb"+w.suffix, bob)
	w.seedNodeMetrics(node)
	noticesPath := "/api/user/nodes/" + node + "/gpu-notices"

	var live wsLiveResp
	w.mustCall(http.MethodGet, "/api/user/nodes/live", aliceAuth, nil, http.StatusOK, "", &live)
	if len(live.Nodes) != 1 {
		t.Fatalf("应只看到一个已绑定节点：%+v", live)
	}
	n := live.Nodes[0]
	if n.NodeID != node || !n.Online || !n.MetricsFresh || n.CPUModel != "Xeon Gold" || n.GPUCount != 4 || len(n.GPUs) != 4 || n.IdleGPUCount != 3 || n.GPUs[1].Idle {
		t.Fatalf("看板内容不正确：%+v", n)
	}
	if n.MemoryTotalMB != 512000 || len(n.DiskMounts) == 0 || n.DiskMounts[0].Mountpoint != "/" {
		t.Fatalf("内存 / 磁盘不正确：%+v", n)
	}
	// 还没有互见：同节点用户为空，响应原文里也没有 bob 的用户名与姓名。
	if len(n.Peers) != 0 {
		t.Fatalf("没有互见时同节点用户应为空：%+v", n.Peers)
	}
	_, raw := w.call(http.MethodGet, "/api/user/nodes/live", aliceAuth, nil)
	for _, secret := range []string{"10.20.30.40", "aa:bb:cc", "SECRET", "secret_ssh_user", bob, "Bob Li"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("看板响应泄漏了 %q：%s", secret, raw)
		}
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/live", carolAuth, nil, http.StatusOK, "", &live)
	if len(live.Nodes) != 0 {
		t.Fatalf("未绑定节点的用户不应看到任何节点：%+v", live)
	}

	// 发布：每人每节点最多 3 条进行中的声明；未绑定的用户 403。
	body := map[string]any{"gpu_indices": []int{0}, "duration_hours": 1, "task_type": "训练"}
	var created [3]wsNoticeResp
	for i := range created {
		w.mustCall(http.MethodPost, noticesPath, aliceAuth, body, http.StatusOK, "", &created[i])
	}
	w.mustCall(http.MethodPost, noticesPath, aliceAuth, body, http.StatusConflict, "gpu_notice_limit_reached", nil)
	w.mustCall(http.MethodPost, noticesPath, carolAuth, body, http.StatusForbidden, "node_not_mapped", nil)
	w.mustCall(http.MethodPost, noticesPath, wsAuth{cookie: aliceAuth.cookie}, body, http.StatusForbidden, "", nil) // 缺 CSRF
	if got := w.count(`SELECT COUNT(*) FROM node_gpu_notices WHERE username=$1 AND node_id=$2 AND status='active'`, alice, node); got != 3 {
		t.Fatalf("应有 3 条进行中的声明，实际 %d", got)
	}

	first, second := created[0].Notice, created[1].Notice
	w.mustCall(http.MethodPost, fmt.Sprintf("%s/%d/release", noticesPath, first.ID), bobAuth, nil, http.StatusForbidden, "gpu_notice_not_owner", nil)
	var extended wsNoticeResp
	w.mustCall(http.MethodPost, fmt.Sprintf("%s/%d/extend", noticesPath, first.ID), aliceAuth, map[string]any{"add_hours": 2}, http.StatusOK, "", &extended)
	var hours float64
	if err := w.store.db.QueryRow(`SELECT EXTRACT(EPOCH FROM (expires_at - starts_at)) / 3600 FROM node_gpu_notices WHERE id=$1`, first.ID).Scan(&hours); err != nil || math.Abs(hours-3) > 0.001 {
		t.Fatalf("延长后应共 3 小时：%.4f %v", hours, err)
	}
	if !extended.Notice.ExpiresAt.Equal(first.ExpiresAt.Add(2 * time.Hour)) {
		t.Fatalf("返回的到期时间不正确：%v → %v", first.ExpiresAt, extended.Notice.ExpiresAt)
	}
	w.mustCall(http.MethodPost, fmt.Sprintf("%s/%d/release", noticesPath, second.ID), aliceAuth, nil, http.StatusOK, "", nil)
	var status string
	if err := w.store.db.QueryRow(`SELECT status FROM node_gpu_notices WHERE id=$1`, second.ID).Scan(&status); err != nil || status != "released" {
		t.Fatalf("释放后状态应为 released：%q %v", status, err)
	}

	// 已到期但仍为 active 的行不占名额，并在下次发布时落库为 expired。
	var staleID int64
	if err := w.store.db.QueryRow(`
INSERT INTO node_gpu_notices(node_id, username, gpu_indices_json, starts_at, expires_at, status)
VALUES ($1, $2, '[2]', NOW() - INTERVAL '2 hours', NOW() - INTERVAL '1 minute', 'active')
RETURNING id`, node, alice).Scan(&staleID); err != nil {
		t.Fatal(err)
	}
	w.mustCall(http.MethodPost, noticesPath, aliceAuth, body, http.StatusOK, "", nil)
	if err := w.store.db.QueryRow(`SELECT status FROM node_gpu_notices WHERE id=$1`, staleID).Scan(&status); err != nil || status != "expired" {
		t.Fatalf("到期的声明应落库为 expired：%q %v", status, err)
	}

	// bob 在看板上看到 alice 的 3 条进行中声明；两人没有互见，发布者匿名，原文里没有 alice 的用户名与姓名。
	_, raw = w.call(http.MethodGet, "/api/user/nodes/live", bobAuth, nil)
	for _, secret := range []string{alice, "爱丽丝"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("互见前 bob 的看板泄漏了 %q：%s", secret, raw)
		}
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/live", bobAuth, nil, http.StatusOK, "", &live)
	notices := live.Nodes[0].Notices
	if len(notices) != 3 || len(live.Nodes[0].Peers) != 0 {
		t.Fatalf("bob 应看到 3 条进行中的声明、没有同节点用户：%+v", live.Nodes[0])
	}
	for _, nt := range notices {
		if nt.Username != "" || nt.IsMine || nt.IdentityRevealed || nt.DisplayName != "同节点匿名成员" || nt.TaskType != "训练" || nt.Status != "active" {
			t.Fatalf("互见前声明应匿名：%+v", nt)
		}
	}

	// 数据库里有 (节点, alice, bob) 的互见记录后，双方都能看到对方的用户名与姓名。
	a, b, _ := canonicalPeerPair(alice, bob)
	if _, err := w.store.db.Exec(`INSERT INTO node_peer_contacts(node_id, user_a, user_b) VALUES ($1, $2, $3)`, node, a, b); err != nil {
		t.Fatal(err)
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/live", bobAuth, nil, http.StatusOK, "", &live)
	notices = live.Nodes[0].Notices
	if len(notices) != 3 || len(live.Nodes[0].Peers) != 1 || live.Nodes[0].Peers[0] != (UserLivePeer{Username: alice, DisplayName: alice + " (爱丽丝)"}) {
		t.Fatalf("互见后 bob 应在同节点用户里看到 alice：%+v", live.Nodes[0])
	}
	for _, nt := range notices {
		if nt.Username != alice || nt.IsMine || !nt.IdentityRevealed || nt.DisplayName != alice+" (爱丽丝)" || nt.TaskType != "训练" || nt.Status != "active" {
			t.Fatalf("互见后声明内容不正确：%+v", nt)
		}
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/live", aliceAuth, nil, http.StatusOK, "", &live)
	if peers := live.Nodes[0].Peers; len(peers) != 1 || peers[0] != (UserLivePeer{Username: bob, DisplayName: bob + " (Bob Li)"}) {
		t.Fatalf("互见后 alice 应在同节点用户里看到 bob：%+v", peers)
	}
}

func TestUserWorkspaceIntegrationGPURequests(t *testing.T) {
	w := newWSIntegration(t)
	node := "it-wsr-" + w.suffix
	other := "it-wso-" + w.suffix
	alice, aliceAuth := w.platformUser("itwra", "")
	bob, bobAuth := w.platformUser("itwrb", "")
	_, carolAuth := w.platformUser("itwrc", "")
	dave, daveAuth := w.platformUser("itwrd", "")
	carol := "itwrc" + w.suffix
	w.mapNode(node, "ra"+w.suffix, alice)
	w.mapNode(node, "rb"+w.suffix, bob)
	w.mapNode(node, "rc"+w.suffix, carol)
	w.mapNode(other, "rd"+w.suffix, dave)
	w.seedNodeMetrics(node)
	reqPath := "/api/user/nodes/" + node + "/gpu-requests"
	respond := func(auth wsAuth, id int64, action string, wantCode int, wantReason string) {
		t.Helper()
		w.mustCall(http.MethodPost, fmt.Sprintf("/api/user/nodes/gpu-requests/%d/respond", id), auth, map[string]any{"action": action, "reply_message": "收到"}, wantCode, wantReason, nil)
	}

	// bob 发布一条声明；alice 针对它发起匿名约卡（目标由后端取 bob，响应里不透露），再发两条广播。
	var bobNotice wsNoticeResp
	w.mustCall(http.MethodPost, "/api/user/nodes/"+node+"/gpu-notices", bobAuth, map[string]any{"gpu_indices": []int{0, 2}, "duration_hours": 4}, http.StatusOK, "", &bobNotice)
	var direct, b1, b2 wsRequestResp
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"notice_id": bobNotice.Notice.ID, "gpu_indices": []int{0}, "message": "借 GPU 0"}, http.StatusOK, "", &direct)
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{}, http.StatusOK, "", &b1)
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"duration_hours": 6}, http.StatusOK, "", &b2)
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{}, http.StatusTooManyRequests, "gpu_request_rate_limited", nil)
	// 定向给没有互见的人：不论对方是否绑定该节点，都是同一个 403（先于限流与其他检查）。
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"to_username": dave}, http.StatusForbidden, "gpu_peer_not_revealed", nil)
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"to_username": bob}, http.StatusForbidden, "gpu_peer_not_revealed", nil)
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"gpu_indices": []int{9}}, http.StatusBadRequest, "invalid_gpu_indices", nil)
	w.mustCall(http.MethodPost, reqPath, daveAuth, map[string]any{}, http.StatusForbidden, "node_not_mapped", nil)
	if direct.Request.ToUsername != "" || direct.Request.ToDisplayName != "用卡声明发布者（匿名）" || direct.Request.IdentityRevealed || direct.Request.IsBroadcast ||
		direct.Request.DurationHours != 2 || b2.Request.DurationHours != 6 || !b1.Request.IsBroadcast || b1.Request.ToDisplayName != "同节点广播" {
		t.Fatalf("请求内容不正确：%+v %+v %+v", direct.Request, b1.Request, b2.Request)
	}
	if got := w.count(`SELECT COUNT(*) FROM node_gpu_requests WHERE id=$1 AND to_username=$2 AND gpu_indices_json='[0]'`, direct.Request.ID, bob); got != 1 {
		t.Fatalf("针对声明的请求应以声明发布者为目标落库：%d", got)
	}

	var list wsRequestList
	w.mustCall(http.MethodGet, "/api/user/nodes/gpu-requests", bobAuth, nil, http.StatusOK, "", &list)
	if len(list.Items) != 3 || list.PendingIncomingCount != 3 || list.Items[0].ID != b2.Request.ID {
		t.Fatalf("bob 的请求列表不正确：%+v", list)
	}
	for _, it := range list.Items {
		if it.FromUsername != "" || it.FromDisplayName != "同节点匿名同学" || it.IdentityRevealed {
			t.Fatalf("互见前 bob 看到的发起人应匿名：%+v", it)
		}
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/gpu-requests", daveAuth, nil, http.StatusOK, "", &list)
	if len(list.Items) != 0 || list.PendingIncomingCount != 0 {
		t.Fatalf("其他节点的用户不应看到这些请求：%+v", list)
	}

	respond(carolAuth, direct.Request.ID, "accept", http.StatusNotFound, "not_found")
	respond(daveAuth, b1.Request.ID, "accept", http.StatusNotFound, "not_found")
	respond(aliceAuth, direct.Request.ID, "accept", http.StatusForbidden, "gpu_request_not_allowed")
	respond(bobAuth, direct.Request.ID, "accept", http.StatusOK, "")
	respond(bobAuth, direct.Request.ID, "decline", http.StatusConflict, "gpu_request_not_pending")
	respond(carolAuth, b1.Request.ID, "decline", http.StatusOK, "")
	respond(aliceAuth, b2.Request.ID, "cancel", http.StatusOK, "")
	for _, tc := range []struct {
		id      int64
		status  string
		replier string
	}{{direct.Request.ID, "accepted", bob}, {b1.Request.ID, "declined", carol}, {b2.Request.ID, "cancelled", alice}} {
		var st, by, reply string
		var at sql.NullTime
		if err := w.store.db.QueryRow(`SELECT status, replied_by, reply_message, replied_at FROM node_gpu_requests WHERE id=$1`, tc.id).Scan(&st, &by, &reply, &at); err != nil {
			t.Fatal(err)
		}
		if st != tc.status || by != tc.replier || reply != "收到" || !at.Valid {
			t.Fatalf("请求 %d 落库不正确：%s %s %q %v", tc.id, st, by, reply, at)
		}
	}
	// 只有接受写入互见记录：该节点上只有 (alice, bob) 一行，记下触发它的请求；拒绝（carol）与撤回不写入。
	a, b, _ := canonicalPeerPair(alice, bob)
	if got := w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE node_id=$1 AND user_a=$2 AND user_b=$3 AND revealed_by_request_id=$4`, node, a, b, direct.Request.ID); got != 1 {
		t.Fatalf("接受后应写入 (alice, bob) 的互见记录：%d", got)
	}
	if got := w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE node_id=$1`, node); got != 1 {
		t.Fatalf("该节点上应只有一条互见记录：%d", got)
	}
	w.mustCall(http.MethodGet, "/api/user/nodes/gpu-requests", bobAuth, nil, http.StatusOK, "", &list)
	if list.PendingIncomingCount != 0 {
		t.Fatalf("全部处理后待处理数应为 0：%+v", list)
	}
	for _, it := range list.Items {
		if it.ID == direct.Request.ID && (it.FromUsername != alice || !it.IdentityRevealed) {
			t.Fatalf("接受后 bob 应看到 alice：%+v", it)
		}
		if it.ID == b1.Request.ID && (it.RepliedBy != "" || it.RepliedByDisplayName != "同节点匿名成员") {
			t.Fatalf("carol 拒绝的广播，bob 不应看到 carol：%+v", it)
		}
	}

	// 互见之后可以定向约卡（bob 还没有在该节点发过请求，不受 alice 的限流影响）。
	var back wsRequestResp
	w.mustCall(http.MethodPost, reqPath, bobAuth, map[string]any{"to_username": alice, "message": "下周还你"}, http.StatusOK, "", &back)
	if back.Request.ToUsername != alice || back.Request.ToDisplayName != alice || !back.Request.IdentityRevealed || back.Request.IsBroadcast {
		t.Fatalf("互见后的定向请求不正确：%+v", back.Request)
	}

	// 回应占卡声明：目标与 GPU 默认取声明，notice_id 落库；carol 与 bob 没有互见，响应里不透露 bob。
	code, raw := w.call(http.MethodPost, reqPath, carolAuth, map[string]any{"notice_id": bobNotice.Notice.ID})
	if code != http.StatusOK || bytes.Contains(raw, []byte(bob)) {
		t.Fatalf("carol 针对声明的请求应成功且不泄漏发布者：%d %s", code, raw)
	}
	var fromNotice wsRequestResp
	if err := json.Unmarshal(raw, &fromNotice); err != nil {
		t.Fatal(err)
	}
	var noticeID sql.NullInt64
	var gpuJSON, to string
	if err := w.store.db.QueryRow(`SELECT notice_id, gpu_indices_json, to_username FROM node_gpu_requests WHERE id=$1`, fromNotice.Request.ID).Scan(&noticeID, &gpuJSON, &to); err != nil {
		t.Fatal(err)
	}
	if !noticeID.Valid || noticeID.Int64 != bobNotice.Notice.ID || gpuJSON != "[0,2]" || to != bob {
		t.Fatalf("回应声明的请求落库不正确：%v %s %s", noticeID, gpuJSON, to)
	}

	// alice 解绑该节点后：不再出现在 bob 的同节点用户里；定向给她时才提示对方没有绑定该节点。
	var live wsLiveResp
	w.mustCall(http.MethodGet, "/api/user/nodes/live", bobAuth, nil, http.StatusOK, "", &live)
	if len(live.Nodes) != 1 || len(live.Nodes[0].Peers) != 1 || live.Nodes[0].Peers[0].Username != alice {
		t.Fatalf("互见后 bob 的同节点用户应只有 alice：%+v", live.Nodes)
	}
	if _, err := w.store.db.Exec(`DELETE FROM user_node_accounts WHERE node_id=$1 AND billing_username=$2`, node, alice); err != nil {
		t.Fatal(err)
	}
	w.mustCall(http.MethodPost, reqPath, bobAuth, map[string]any{"to_username": alice}, http.StatusBadRequest, "target_not_on_node", nil)
	w.mustCall(http.MethodGet, "/api/user/nodes/live", bobAuth, nil, http.StatusOK, "", &live)
	if len(live.Nodes) != 1 || len(live.Nodes[0].Peers) != 0 {
		t.Fatalf("已解绑的互见同学不应出现在同节点用户里：%+v", live.Nodes[0].Peers)
	}
}

// wsAssertRawNoLeak：响应原文里不能出现任何一个 secret（用户名、真实姓名）。
func wsAssertRawNoLeak(t *testing.T, what string, raw []byte, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && bytes.Contains(raw, []byte(s)) {
			t.Fatalf("%s 泄漏了 %q：%s", what, s, raw)
		}
	}
}

// 双向匿名的完整流程：互见前看板与请求列表的原文里没有对方的用户名与姓名；定向请求 403；针对声明的匿名约卡
// 成功且不泄漏发布者；拒绝不产生互见；接受在同一事务里写入 (节点, min, max, 请求) 且只对该节点生效。
// 用户名里带下划线：按字节序 alice < zed，而 en_US.UTF-8（CI 的 PostgreSQL 默认排序）忽略下划线后 zed < alice，
// 验证 node_peer_contacts 的 COLLATE "C" 与控制器的字节序一致。
func TestUserWorkspaceIntegrationPeerContactsDoubleBlind(t *testing.T) {
	w := newWSIntegration(t)
	ctx := context.Background()
	node := "it-wsk-" + w.suffix
	other := "it-wsk2-" + w.suffix
	alice, aliceAuth := w.platformUser("itwk_z", "爱丽丝")
	zed, zedAuth := w.platformUser("itwka", "神秘人")
	tom, tomAuth := w.platformUser("itwkt", "Tom Third")
	if !(alice < zed) {
		t.Fatalf("用例前提：按字节序 %q < %q", alice, zed)
	}
	w.mapNode(node, "qa"+w.suffix, alice)
	w.mapNode(node, "qz"+w.suffix, zed)
	w.mapNode(node, "qt"+w.suffix, tom)
	w.mapNode(other, "qa"+w.suffix, alice)
	w.mapNode(other, "qz"+w.suffix, zed)
	w.seedNodeMetrics(node)
	w.seedNodeMetrics(other)
	aliceSecrets := []string{alice, "爱丽丝"}
	zedSecrets := []string{zed, "神秘人"}
	tomSecrets := []string{tom, "Tom Third"}
	const live, list = "/api/user/nodes/live", "/api/user/nodes/gpu-requests"
	reqPath := "/api/user/nodes/" + node + "/gpu-requests"
	get := func(auth wsAuth, path string) []byte {
		t.Helper()
		code, raw := w.call(http.MethodGet, path, auth, nil)
		if code != http.StatusOK {
			t.Fatalf("GET %s：%d %s", path, code, raw)
		}
		return raw
	}
	liveNode := func(raw []byte, nodeID string) UserLiveNode {
		t.Helper()
		var resp wsLiveResp
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		for _, n := range resp.Nodes {
			if n.NodeID == nodeID {
				return n
			}
		}
		t.Fatalf("看板里没有节点 %s：%s", nodeID, raw)
		return UserLiveNode{}
	}
	items := func(raw []byte) []NodeGPURequest {
		t.Helper()
		var resp wsRequestList
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Items
	}
	respond := func(auth wsAuth, id int64, action string) []byte {
		t.Helper()
		code, raw := w.call(http.MethodPost, fmt.Sprintf("/api/user/nodes/gpu-requests/%d/respond", id), auth, map[string]any{"action": action, "reply_message": "收到"})
		if code != http.StatusOK {
			t.Fatalf("%s 请求 %d：%d %s", action, id, code, raw)
		}
		return raw
	}
	contactsOf := func(username string) int {
		return w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE user_a=$1 OR user_b=$1`, username)
	}

	var zedNotice, zedNoticeOther wsNoticeResp
	w.mustCall(http.MethodPost, "/api/user/nodes/"+node+"/gpu-notices", zedAuth, map[string]any{"gpu_indices": []int{2, 3}, "duration_hours": 6, "task_type": "训练"}, http.StatusOK, "", &zedNotice)
	w.mustCall(http.MethodPost, "/api/user/nodes/"+other+"/gpu-notices", zedAuth, map[string]any{"gpu_indices": []int{0}, "duration_hours": 6}, http.StatusOK, "", &zedNoticeOther)

	// 1) 互见前的看板：原文零泄漏，声明匿名，同节点用户为空。
	raw := get(aliceAuth, live)
	wsAssertRawNoLeak(t, "alice 的看板", raw, append(zedSecrets, tomSecrets...)...)
	n := liveNode(raw, node)
	if len(n.Notices) != 1 || n.Notices[0].ID != zedNotice.Notice.ID || n.Notices[0].Username != "" || n.Notices[0].DisplayName != "同节点匿名成员" ||
		n.Notices[0].IdentityRevealed || n.Notices[0].TaskType != "训练" || len(n.Peers) != 0 || len(liveNode(raw, other).Peers) != 0 {
		t.Fatalf("互见前看板应匿名：%+v", n)
	}
	wsAssertRawNoLeak(t, "zed 的看板", get(zedAuth, live), append(aliceSecrets, tomSecrets...)...)
	wsAssertRawNoLeak(t, "tom 的看板", get(tomAuth, live), append(aliceSecrets, zedSecrets...)...)

	// 2) 定向给陌生人：403；针对声明的匿名约卡：成功，原文不泄漏发布者，落库的目标是 zed。
	code, raw := w.call(http.MethodPost, reqPath, aliceAuth, map[string]any{"to_username": zed})
	if code != http.StatusForbidden || !bytes.Contains(raw, []byte("gpu_peer_not_revealed")) || !bytes.Contains(raw, []byte("尚未与该同学建立沟通，请先通过广播或针对用卡声明发起匿名约卡")) {
		t.Fatalf("定向给陌生人应 403 gpu_peer_not_revealed：%d %s", code, raw)
	}
	code, raw = w.call(http.MethodPost, reqPath, aliceAuth, map[string]any{"notice_id": zedNotice.Notice.ID, "message": "想借两小时"})
	if code != http.StatusOK {
		t.Fatalf("针对声明的约卡应成功：%d %s", code, raw)
	}
	wsAssertRawNoLeak(t, "发起约卡的响应", raw, zedSecrets...)
	var first wsRequestResp
	if err := json.Unmarshal(raw, &first); err != nil {
		t.Fatal(err)
	}
	if first.Request.ToUsername != "" || first.Request.ToDisplayName != "用卡声明发布者（匿名）" || first.Request.IdentityRevealed || first.Request.IsBroadcast {
		t.Fatalf("针对声明的请求应匿名返回：%+v", first.Request)
	}
	if got := w.count(`SELECT COUNT(*) FROM node_gpu_requests WHERE id=$1 AND to_username=$2`, first.Request.ID, zed); got != 1 {
		t.Fatalf("后端应以声明发布者为目标落库：%d", got)
	}

	// 3) zed 收到的请求：发起人匿名；4) zed 拒绝：不写互见记录，双方仍匿名。
	raw = get(zedAuth, list)
	wsAssertRawNoLeak(t, "zed 的请求列表", raw, aliceSecrets...)
	if it := items(raw); len(it) != 1 || it[0].FromUsername != "" || it[0].FromDisplayName != "同节点匿名同学" || it[0].IdentityRevealed || !it[0].CanRespond {
		t.Fatalf("zed 收到的请求应匿名：%+v", it)
	}
	wsAssertRawNoLeak(t, "zed 拒绝的响应", respond(zedAuth, first.Request.ID, "decline"), aliceSecrets...)
	if got := contactsOf(alice) + contactsOf(zed); got != 0 {
		t.Fatalf("拒绝不应写入互见记录：%d", got)
	}
	raw = get(aliceAuth, list)
	wsAssertRawNoLeak(t, "alice 的请求列表（被拒绝后）", raw, zedSecrets...)
	if it := items(raw); len(it) != 1 || it[0].Status != "declined" || it[0].RepliedBy != "" || it[0].RepliedByDisplayName != "同节点匿名成员" || it[0].IdentityRevealed {
		t.Fatalf("被陌生人拒绝后，处理人应匿名：%+v", it)
	}
	wsAssertRawNoLeak(t, "zed 的请求列表（拒绝后）", get(zedAuth, list), aliceSecrets...)
	wsAssertRawNoLeak(t, "alice 的看板（被拒绝后）", get(aliceAuth, live), zedSecrets...)

	// 5) 再约一次并被接受：响应里双方实名；只写入 (node, alice, zed) 一行。
	var second wsRequestResp
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"notice_id": zedNotice.Notice.ID}, http.StatusOK, "", &second)
	var accepted wsRequestResp
	if err := json.Unmarshal(respond(zedAuth, second.Request.ID, "accept"), &accepted); err != nil {
		t.Fatal(err)
	}
	if got := accepted.Request; got.Status != "accepted" || !got.IdentityRevealed || got.FromUsername != alice || got.FromDisplayName != alice+" (爱丽丝)" ||
		got.RepliedBy != zed || got.RepliedByDisplayName != zed+" (神秘人)" || got.ToUsername != zed {
		t.Fatalf("接受后双方应实名：%+v", got)
	}
	var userA, userB string
	var revealedBy sql.NullInt64
	var revealedAt sql.NullTime
	if err := w.store.db.QueryRow(`SELECT user_a, user_b, revealed_by_request_id, revealed_at FROM node_peer_contacts WHERE node_id=$1`, node).Scan(&userA, &userB, &revealedBy, &revealedAt); err != nil {
		t.Fatalf("接受后该节点应有一条互见记录：%v", err)
	}
	if userA != alice || userB != zed || !revealedBy.Valid || revealedBy.Int64 != second.Request.ID || !revealedAt.Valid {
		t.Fatalf("互见记录不正确（应按字节序 user_a=%s）：%s %s %v %v", alice, userA, userB, revealedBy, revealedAt)
	}
	if got := contactsOf(alice); got != 1 || w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE node_id=$1`, other) != 0 {
		t.Fatalf("互见只应写在接受请求的节点上：alice 共 %d 条", got)
	}
	for _, tc := range []struct {
		nodeID, x, y string
		want         bool
	}{{node, alice, zed, true}, {node, zed, alice, true}, {other, alice, zed, false}, {node, alice, tom, false}} {
		if got, err := w.store.HasNodePeerContact(ctx, tc.nodeID, tc.x, tc.y); err != nil || got != tc.want {
			t.Fatalf("HasNodePeerContact(%s, %s, %s) = %v %v，期望 %v", tc.nodeID, tc.x, tc.y, got, err, tc.want)
		}
	}

	// 6) 互见之后：该节点上的声明、同节点用户、请求列表都实名；另一个节点上仍互相匿名。
	raw = get(aliceAuth, live)
	n = liveNode(raw, node)
	if nt := n.Notices[0]; nt.Username != zed || nt.DisplayName != zed+" (神秘人)" || !nt.IdentityRevealed || nt.IsMine {
		t.Fatalf("互见后 zed 的声明应实名：%+v", nt)
	}
	if len(n.Peers) != 1 || n.Peers[0] != (UserLivePeer{Username: zed, DisplayName: zed + " (神秘人)"}) {
		t.Fatalf("互见后 alice 的同节点用户应只有 zed：%+v", n.Peers)
	}
	o := liveNode(raw, other)
	otherRaw, _ := json.Marshal(o)
	wsAssertRawNoLeak(t, "alice 看板里的另一个节点", otherRaw, zedSecrets...)
	if len(o.Notices) != 1 || o.Notices[0].ID != zedNoticeOther.Notice.ID || o.Notices[0].IdentityRevealed || len(o.Peers) != 0 {
		t.Fatalf("另一个节点上仍应匿名：%+v", o)
	}
	if zn := liveNode(get(zedAuth, live), node); len(zn.Peers) != 1 || zn.Peers[0] != (UserLivePeer{Username: alice, DisplayName: alice + " (爱丽丝)"}) {
		t.Fatalf("互见后 zed 的同节点用户应只有 alice：%+v", zn.Peers)
	}
	for _, it := range items(get(aliceAuth, list)) {
		if !it.IdentityRevealed || it.ToUsername != zed || it.RepliedBy != zed || it.RepliedByDisplayName != zed+" (神秘人)" {
			t.Fatalf("互见后 alice 的请求都应实名：%+v", it)
		}
	}
	for _, it := range items(get(zedAuth, list)) {
		if !it.IdentityRevealed || it.FromUsername != alice || it.FromDisplayName != alice+" (爱丽丝)" {
			t.Fatalf("互见后 zed 的请求都应实名：%+v", it)
		}
	}

	// 7) 互见后可以在该节点上定向约卡，另一个节点上仍然 403。
	var direct wsRequestResp
	w.mustCall(http.MethodPost, reqPath, aliceAuth, map[string]any{"to_username": zed}, http.StatusOK, "", &direct)
	if !direct.Request.IdentityRevealed || direct.Request.ToUsername != zed || direct.Request.ToDisplayName != zed+" (神秘人)" {
		t.Fatalf("互见后的定向请求应实名：%+v", direct.Request)
	}
	w.mustCall(http.MethodPost, "/api/user/nodes/"+other+"/gpu-requests", aliceAuth, map[string]any{"to_username": zed}, http.StatusForbidden, "gpu_peer_not_revealed", nil)

	// 8) 第三方 tom 自始至终看不到两人。
	wsAssertRawNoLeak(t, "tom 的看板（互见后）", get(tomAuth, live), append(aliceSecrets, zedSecrets...)...)
	wsAssertRawNoLeak(t, "tom 的请求列表（互见后）", get(tomAuth, list), append(aliceSecrets, zedSecrets...)...)
}

// 迁移 0092 把迁移前已被接受的约卡请求补写为互见记录（每对用户每个节点取最早的一条），拒绝与待处理的不补写；
// 迁移可以重复执行。用户名同样选成字节序与 en_US 排序相反的一对，验证补写时的 LEAST / GREATEST 也按 "C" 排序。
func TestUserWorkspaceIntegrationPeerContactsMigrationBackfill(t *testing.T) {
	w := newWSIntegration(t)
	node := "it-wsm-" + w.suffix
	x, _ := w.platformUser("itwm_z", "")
	y, _ := w.platformUser("itwma", "")
	z, _ := w.platformUser("itwmt", "")
	insert := func(from, to, status, by string, repliedAt any) int64 {
		t.Helper()
		var id int64
		if err := w.store.db.QueryRow(`
INSERT INTO node_gpu_requests(node_id, from_username, to_username, status, replied_by, replied_at)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, node, from, to, status, by, repliedAt).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	earliest := time.Date(2026, 12, 1, 10, 0, 0, 0, beijingLocation)
	// y 接受了 x 的两条请求（取较早的一条）；x 的广播被 z 拒绝；z 发给 y 的请求还在待处理。
	later := insert(x, y, "accepted", y, earliest.Add(24*time.Hour))
	first := insert(x, y, "accepted", y, earliest)
	insert(x, "", "declined", z, earliest.Add(48*time.Hour))
	insert(z, y, "pending", "", nil)
	if first < later {
		t.Fatalf("用例前提：较早接受的请求 id 更大，验证按接受时间而不是 id 取最早")
	}

	sqlText, err := os.ReadFile(filepath.Join("..", "database", "migrations", "0092_node_peer_contacts.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w.store.db.Exec(string(sqlText)); err != nil {
			t.Fatalf("第 %d 次执行迁移 0092 失败：%v", i+1, err)
		}
	}
	var userA, userB string
	var revealedBy int64
	var revealedAt time.Time
	if err := w.store.db.QueryRow(`SELECT user_a, user_b, revealed_by_request_id, revealed_at FROM node_peer_contacts WHERE node_id=$1`, node).Scan(&userA, &userB, &revealedBy, &revealedAt); err != nil {
		t.Fatalf("应补写一条互见记录：%v", err)
	}
	if userA != x || userB != y || revealedBy != first || !revealedAt.Equal(earliest) {
		t.Fatalf("补写的互见记录不正确：%s %s #%d %v（期望 %s %s #%d %v）", userA, userB, revealedBy, revealedAt, x, y, first, earliest)
	}
	if got := w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE node_id=$1`, node); got != 1 {
		t.Fatalf("拒绝与待处理的请求不应补写互见记录：%d 条", got)
	}
}

func TestUserWorkspaceIntegrationPointsRequests(t *testing.T) {
	w := newWSIntegration(t)
	ctx := context.Background()
	node := "it-wsp-" + w.suffix
	alice, aliceAuth := w.platformUser("itwpa", "爱丽丝")
	bob, bobAuth := w.platformUser("itwpb", "")
	_, carolAuth := w.platformUser("itwpc", "")
	carol := "itwpc" + w.suffix
	pu, puAuth := w.powerUser("itwpu", true, false)
	_, reviewerAuth := w.powerUser("itwpr", false, true)
	_, recordsAuth := w.powerUser("itwpn", false, false)
	admin := wsAuth{bearer: wsIntegrationAdminToken}
	w.mapNode(node, "pb"+w.suffix, bob)
	if _, err := w.store.db.Exec(`INSERT INTO users(username, balance) VALUES ($1, 20)`, alice); err != nil {
		t.Fatal(err)
	}

	var a wsPointsResp
	w.mustCall(http.MethodPost, "/api/user/points-requests", aliceAuth, map[string]any{"requested_amount": 50, "category": "实验", "reason": "跑大模型实验"}, http.StatusOK, "", &a)
	w.mustCall(http.MethodPost, "/api/user/points-requests", aliceAuth, map[string]any{"requested_amount": 5, "reason": "再来一条"}, http.StatusConflict, "points_request_pending_exists", nil)
	// 绕过应用层检查时，部分唯一索引兜底“每人一条待审批”。
	if _, err := w.store.CreatePointsRequest(ctx, PointsRequest{Username: alice, PointsType: "general", RequestedAmount: 5, Reason: "x"}, time.Now(), nil); !errors.Is(err, errPointsRequestPendingExists) {
		t.Fatalf("唯一索引应拦截第二条待审批申请：%v", err)
	}
	w.mustCall(http.MethodPost, "/api/user/points-requests", bobAuth, map[string]any{"points_type": "node_exclusive", "node_id": "it-unmapped-" + w.suffix, "requested_amount": 5, "reason": "x"}, http.StatusBadRequest, "node_not_mapped", nil)

	var review struct {
		Items []PointsRequestReviewItem `json:"items"`
	}
	w.mustCall(http.MethodGet, "/api/admin/points-requests?status=pending", admin, nil, http.StatusOK, "", &review)
	var found *PointsRequestReviewItem
	for i := range review.Items {
		if review.Items[i].RequestID == a.Item.RequestID {
			found = &review.Items[i]
		}
	}
	if found == nil || found.RealName != "爱丽丝" || found.StudentID != "SID-"+alice || found.Advisor != "测试导师" || found.CurrentGeneralBalance != 20 || found.CurrentUsableBalance != 20 || !found.AccountExists || found.Category != "实验" {
		t.Fatalf("审批列表的申请人信息不正确：%+v", found)
	}
	var mine struct {
		Items []PointsRequest `json:"items"`
	}
	w.mustCall(http.MethodGet, "/api/user/points-requests", aliceAuth, nil, http.StatusOK, "", &mine)
	if len(mine.Items) != 1 || mine.Items[0].RequestID != a.Item.RequestID {
		t.Fatalf("用户只看到自己的申请：%+v", mine)
	}

	// 只有审核权限的高级用户不能审批积分申请；有“积分用户管理”权限的可以，且写积分记录。
	approvePath := fmt.Sprintf("/api/admin/points-requests/%d/approve", a.Item.RequestID)
	w.mustCall(http.MethodPost, approvePath, reviewerAuth, map[string]any{}, http.StatusForbidden, "", nil)
	w.mustCall(http.MethodPost, approvePath, wsAuth{cookie: puAuth.cookie}, map[string]any{}, http.StatusForbidden, "", nil) // 缺 CSRF
	var approved wsPointsResp
	w.mustCall(http.MethodPost, approvePath, puAuth, map[string]any{"review_note": "按课题组额度"}, http.StatusOK, "", &approved)
	if approved.Item.Status != "approved" || approved.Item.ApprovedAmount == nil || *approved.Item.ApprovedAmount != 50 || approved.Item.ReviewedBy != pu || approved.Item.ReviewedAt == nil {
		t.Fatalf("通过结果不正确：%+v", approved.Item)
	}
	if got := w.balance(alice); got != 70 {
		t.Fatalf("通用积分应从 20 加到 70，实际 %.4f", got)
	}
	var amount float64
	var method, scope, reason string
	if err := w.store.db.QueryRow(`SELECT amount, method, points_scope, reason FROM recharge_records WHERE username=$1 ORDER BY recharge_id DESC LIMIT 1`, alice).Scan(&amount, &method, &scope, &reason); err != nil {
		t.Fatal(err)
	}
	if amount != 50 || method != "points_adjust_plus" || scope != "general" || reason != fmt.Sprintf("积分申请 #%d 通过：按课题组额度", a.Item.RequestID) {
		t.Fatalf("积分记录不正确：%.4f %s %s %q", amount, method, scope, reason)
	}
	w.mustCall(http.MethodPost, approvePath, admin, map[string]any{}, http.StatusConflict, "points_request_not_pending", nil)
	if got := w.count(`SELECT COUNT(*) FROM recharge_records WHERE username=$1`, alice); got != 1 {
		t.Fatalf("重复审批不能重复加分：%d 条积分记录", got)
	}

	// 节点专属积分：admin_token 审批，审批人记为 admin。
	var ex wsPointsResp
	w.mustCall(http.MethodPost, "/api/user/points-requests", bobAuth, map[string]any{"points_type": "node_exclusive", "node_id": node, "requested_amount": 80, "reason": "独占节点"}, http.StatusOK, "", &ex)
	w.mustCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/approve", ex.Item.RequestID), admin, map[string]any{"approved_amount": 30}, http.StatusOK, "", nil)
	var exBalance float64
	var updatedBy string
	if err := w.store.db.QueryRow(`SELECT balance, updated_by FROM user_node_exclusive_points WHERE username=$1 AND node_id=$2`, bob, node).Scan(&exBalance, &updatedBy); err != nil || exBalance != 30 || updatedBy != "admin" {
		t.Fatalf("节点专属积分不正确：%.4f %q %v", exBalance, updatedBy, err)
	}
	var nodeCol sql.NullString
	if err := w.store.db.QueryRow(`SELECT amount, method, points_scope, node_id FROM recharge_records WHERE username=$1 ORDER BY recharge_id DESC LIMIT 1`, bob).Scan(&amount, &method, &scope, &nodeCol); err != nil {
		t.Fatal(err)
	}
	if amount != 30 || method != "points_adjust_node_plus" || scope != "node_exclusive" || nodeCol.String != node {
		t.Fatalf("节点专属积分记录不正确：%.4f %s %s %v", amount, method, scope, nodeCol)
	}

	// 驳回：必须写原因，不加分。
	var c wsPointsResp
	w.mustCall(http.MethodPost, "/api/user/points-requests", carolAuth, map[string]any{"requested_amount": 10, "reason": "x"}, http.StatusOK, "", &c)
	rejectPath := fmt.Sprintf("/api/admin/points-requests/%d/reject", c.Item.RequestID)
	w.mustCall(http.MethodPost, rejectPath, admin, map[string]any{}, http.StatusBadRequest, "invalid_review_note", nil)
	w.mustCall(http.MethodPost, rejectPath, admin, map[string]any{"review_note": "材料不全"}, http.StatusOK, "", nil)
	var st, note string
	var reviewedAt sql.NullTime
	var approvedAmount sql.NullFloat64
	if err := w.store.db.QueryRow(`SELECT status, review_note, reviewed_at, approved_amount FROM points_requests WHERE request_id=$1`, c.Item.RequestID).Scan(&st, &note, &reviewedAt, &approvedAmount); err != nil {
		t.Fatal(err)
	}
	if st != "rejected" || note != "材料不全" || !reviewedAt.Valid || approvedAmount.Valid || w.count(`SELECT COUNT(*) FROM recharge_records WHERE username=$1`, carol) != 0 {
		t.Fatalf("驳回落库不正确：%s %q %v %v", st, note, reviewedAt, approvedAmount)
	}

	// 申请人账号已不存在：整体回滚，不会凭空建 users 行。
	ghost := "itwpg" + w.suffix
	t.Cleanup(func() { wsIntegrationCleanup(w.store, ghost) })
	var ghostID int64
	if err := w.store.db.QueryRow(`INSERT INTO points_requests(username, requested_amount, reason) VALUES ($1, 10, 'x') RETURNING request_id`, ghost).Scan(&ghostID); err != nil {
		t.Fatal(err)
	}
	w.mustCall(http.MethodPost, fmt.Sprintf("/api/admin/points-requests/%d/approve", ghostID), admin, map[string]any{}, http.StatusConflict, "points_request_account_missing", nil)
	if w.count(`SELECT COUNT(*) FROM points_requests WHERE request_id=$1 AND status='pending' AND approved_amount IS NULL`, ghostID) != 1 || w.count(`SELECT COUNT(*) FROM users WHERE username=$1`, ghost) != 0 {
		t.Fatal("账号不存在时审批必须整体回滚")
	}

	// 导航待办数：只返回调用方有权限处理的计数。
	type navSummary struct {
		ReviewPending        int64 `json:"review_pending"`
		RegistrationPending  int64 `json:"registration_pending"`
		ProfilePending       int64 `json:"profile_pending"`
		PointsRequestPending int64 `json:"points_request_pending"`
	}
	pending := int64(w.count(`SELECT COUNT(1) FROM points_requests WHERE status='pending'`))
	if pending < 1 {
		t.Fatalf("此时至少有一条待审批申请：%d", pending)
	}
	var nav navSummary
	w.mustCall(http.MethodGet, "/api/admin/navigation-summary", puAuth, nil, http.StatusOK, "", &nav)
	if nav.PointsRequestPending != pending || nav.RegistrationPending != 0 || nav.ProfilePending != 0 || nav.ReviewPending != 0 {
		t.Fatalf("只有积分权限的高级用户：%+v（期望积分申请 %d）", nav, pending)
	}
	w.mustCall(http.MethodGet, "/api/admin/navigation-summary", reviewerAuth, nil, http.StatusOK, "", &nav)
	if nav.PointsRequestPending != 0 {
		t.Fatalf("只有审核权限的高级用户不应看到积分申请数：%+v", nav)
	}
	w.mustCall(http.MethodGet, "/api/admin/navigation-summary", recordsAuth, nil, http.StatusForbidden, "", nil)
	w.mustCall(http.MethodGet, "/api/admin/navigation-summary", admin, nil, http.StatusOK, "", &nav)
	if nav.PointsRequestPending != pending {
		t.Fatalf("管理员应看到全部待审批积分申请：%+v（期望 %d）", nav, pending)
	}
}

func TestUserWorkspaceIntegrationFollowsAccountRenameAndDeletion(t *testing.T) {
	w := newWSIntegration(t)
	ctx := context.Background()
	node := "it-wsl-" + w.suffix
	other := "it-wsl2-" + w.suffix
	// 字节序：low < old < dup < peer < renamed。改名后 old 从 (old, peer) 的 user_a 变成 (peer, renamed) 的 user_b。
	low, _ := w.platformUser("itwla", "")
	old, _ := w.platformUser("itwlm", "")
	dup, _ := w.platformUser("itwlp", "")
	peer, _ := w.platformUser("itwlq", "")
	renamed := "itwlz" + w.suffix
	t.Cleanup(func() { wsIntegrationCleanup(w.store, renamed) })
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := w.store.db.Exec(q, args...); err != nil {
			t.Fatalf("%s：%v", q, err)
		}
	}
	exec(`INSERT INTO node_gpu_notices(node_id, username, expires_at) VALUES ($1, $2, NOW() + INTERVAL '1 hour')`, node, old)
	exec(`INSERT INTO node_gpu_requests(node_id, from_username, to_username) VALUES ($1, $2, $3)`, node, old, peer)
	// peer 发给 old、由 old 接受：改名后 to_username 与 replied_by 都应换成新用户名。
	exec(`INSERT INTO node_gpu_requests(node_id, from_username, to_username, status, replied_by) VALUES ($1, $2, $3, 'accepted', $3)`, node, peer, old)
	exec(`INSERT INTO points_requests(username, requested_amount, reason) VALUES ($1, 10, '改名前提交')`, old)
	revealedAt := time.Date(2026, 12, 1, 9, 30, 0, 0, beijingLocation)
	contact := func(nodeID, a, b string, requestID any) {
		t.Helper()
		exec(`INSERT INTO node_peer_contacts(node_id, user_a, user_b, revealed_by_request_id, revealed_at) VALUES ($1, $2, $3, $4, $5)`, nodeID, a, b, requestID, revealedAt)
	}
	contact(node, old, peer, 11)   // 改名后顺序翻转：(peer, renamed)
	contact(node, low, old, 12)    // 改名后顺序不变：(low, renamed)
	contact(other, old, peer, nil) // 其他节点上的同一对
	contact(node, old, dup, 13)    // 与新用户名已有的 (dup, renamed) 重复：保留已有的那条
	contact(node, dup, renamed, 14)
	contact(node, old, renamed, 15) // 对方就是新用户名：改名后无意义，丢弃
	contact(node, low, peer, 16)    // 与改名无关

	if err := w.store.CreateProfileChangeRequest(ctx, old, renamed, renamed+"@example.com", "SID-"+renamed, "改用户名"); err != nil {
		t.Fatalf("提交改名申请失败：%v", err)
	}
	reqs, err := w.store.ListProfileChangeRequestsByUser(ctx, old, 10)
	if err != nil || len(reqs) == 0 {
		t.Fatalf("读取改名申请失败：%v %d", err, len(reqs))
	}
	if err := w.store.WithTx(ctx, func(tx *sql.Tx) error {
		_, err := w.store.ReviewProfileChangeRequestTx(ctx, tx, reqs[0].RequestID, "approved", "it-admin", time.Now())
		return err
	}); err != nil {
		t.Fatalf("通过改名申请失败：%v", err)
	}
	for _, tc := range []struct {
		query string
		want  int
	}{
		{`SELECT COUNT(*) FROM node_gpu_notices WHERE username=$1`, 1},
		{`SELECT COUNT(*) FROM node_gpu_requests WHERE from_username=$1`, 1},
		{`SELECT COUNT(*) FROM node_gpu_requests WHERE to_username=$1 AND replied_by=$1`, 1},
		{`SELECT COUNT(*) FROM points_requests WHERE username=$1 AND status='pending'`, 1},
	} {
		if got := w.count(tc.query, renamed); got != tc.want {
			t.Fatalf("改名后 %s = %d，期望 %d", tc.query, got, tc.want)
		}
	}
	if got := w.count(`SELECT COUNT(*) FROM points_requests WHERE username=$1`, old); got != 0 {
		t.Fatalf("旧用户名下不应再有积分申请：%d", got)
	}
	// 互见记录随改名迁移，并按字节序重新排好 user_a / user_b；保留原来的触发请求与时间。
	type contactRow struct {
		nodeID, a, b string
		requestID    int64
	}
	var gotContacts []contactRow
	rows, err := w.store.db.Query(`
SELECT node_id, user_a, user_b, COALESCE(revealed_by_request_id, 0), revealed_at
FROM node_peer_contacts
WHERE user_a = ANY($1) OR user_b = ANY($1)
ORDER BY node_id COLLATE "C", user_a, user_b`, pq.Array([]string{low, old, dup, peer, renamed}))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var r contactRow
		var at time.Time
		if err := rows.Scan(&r.nodeID, &r.a, &r.b, &r.requestID, &at); err != nil {
			t.Fatal(err)
		}
		if !at.Equal(revealedAt) {
			t.Fatalf("改名不应改变互见时间：%+v %v", r, at)
		}
		gotContacts = append(gotContacts, r)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	// 按字节序（COLLATE "C"）排列：node 的 "it-wsl-" 排在 other 的 "it-wsl2-" 之前；
	// (old, dup) 与已有的 (dup, renamed) 冲突时保留已有行（请求 14），(old, renamed) 改名后成了自己和自己，直接丢弃。
	wantContacts := []contactRow{
		{node, low, peer, 16},
		{node, low, renamed, 12},
		{node, dup, renamed, 14},
		{node, peer, renamed, 11},
		{other, peer, renamed, 0},
	}
	if fmt.Sprint(gotContacts) != fmt.Sprint(wantContacts) {
		t.Fatalf("改名后的互见记录不正确：\n实际 %v\n期望 %v", gotContacts, wantContacts)
	}

	// 删除（归档）平台账号：四张表里与该账号相关的行一并清理，对方发出的请求也删除；与其无关的互见记录保留。
	if err := w.store.WithTx(ctx, func(tx *sql.Tx) error {
		_, err := w.store.ArchiveUserAccountTx(ctx, tx, renamed, "it-admin", "集成测试")
		return err
	}); err != nil {
		t.Fatalf("删除账号失败：%v", err)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM node_gpu_notices WHERE username=$1`,
		`SELECT COUNT(*) FROM node_gpu_requests WHERE from_username=$1 OR to_username=$1`,
		`SELECT COUNT(*) FROM points_requests WHERE username=$1`,
		`SELECT COUNT(*) FROM node_peer_contacts WHERE user_a=$1 OR user_b=$1`,
	} {
		if got := w.count(q, renamed); got != 0 {
			t.Fatalf("删除账号后 %s = %d", q, got)
		}
	}
	if got := w.count(`SELECT COUNT(*) FROM node_peer_contacts WHERE node_id=$1 AND user_a=$2 AND user_b=$3`, node, low, peer); got != 1 {
		t.Fatalf("与被删除账号无关的互见记录应保留：%d", got)
	}
	_, _ = w.store.db.Exec(`DELETE FROM deleted_user_accounts WHERE username=$1`, renamed)
}

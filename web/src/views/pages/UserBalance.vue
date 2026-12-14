<template>
  <div class="user-fun-page">
    <el-card class="user-fun-card balance-card">
      <template #header>
        <div class="row">
          <div class="title-group">
            <h2 class="user-fun-head-title">
              <el-badge :is-dot="pointsUnreadCount > 0" type="danger">
                <span>我的积分</span>
              </el-badge>
            </h2>
            <el-tag v-if="resp" :type="tagType(resp.status)" effect="light" size="small">
              {{ statusLabel(resp.status) }}
            </el-tag>
            <InfoTip
              v-if="resp && statusReason"
              :content="statusReason"
              :tone="resp.status === 'normal' ? 'info' : 'warning'"
            />
          </div>
          <el-space>
            <el-button size="small" type="success" plain @click="openPointsRequestDialog">申请积分</el-button>
            <el-button size="small" plain @click="toggleOnboardingGuide">
              {{ showOnboardingGuide ? "收起引导" : "新手引导" }}
            </el-button>
            <el-button :loading="loading" type="primary" @click="query">刷新</el-button>
          </el-space>
        </div>
      </template>

      <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />

      <div v-if="showTwoFactorPrompt" class="twofa-banner mb">
        <div class="twofa-banner-main">
          <span class="twofa-banner-text">建议开启双重验证（2FA），提升账号安全性。</span>
          <InfoTip content="开启后登录时需额外输入 6 位动态验证码，可有效防止密码泄露导致的风险。此提醒关闭后不再重复弹出。" tone="warning" />
        </div>
        <div class="twofa-banner-actions">
          <el-button size="small" type="warning" plain @click="goProfile">前往开启</el-button>
          <el-button size="small" text @click="dismissTwoFactorPrompt">不再提醒</el-button>
        </div>
      </div>

      <el-alert
        v-if="resp && resp.status === 'warning'"
        :title="`积分已进入预警区：当前可用积分 ${fmt2(usableBalance)}，预警阈值 ${fmt2(resp.warning_threshold_points ?? 0)}。请尽快充值，避免触发限速。`"
        type="warning"
        show-icon
        :closable="false"
        class="mb"
      />
      <el-alert
        v-if="resp && resp.status === 'limited'"
        :title="`已触发限速：当前可用积分 ${fmt2(usableBalance)}。当前仅可进行轻量操作。`"
        type="error"
        show-icon
        :closable="false"
        class="mb"
      />
      <el-alert
        v-if="resp && resp.status === 'blocked'"
        :title="
          resp.manual_blocked
            ? '该平台账号已被管理员加入黑名单。当前不能使用平台资源，如有疑问请联系管理员。'
            : `已欠费：当前欠费 ${fmt2(resp.current_overdraft_points ?? 0)}，每月最大欠费上限 ${fmt2(resp.monthly_max_overdraft_limit ?? 0)}。${
                resp.overdraft_exceeded
                  ? '已超过欠费上限：GPU 已禁用，CPU 已限速，且首次越线会强制清理全部进程。'
                  : '未超过欠费上限：当前以限速为主，GPU 暂不禁用。'
              }`
        "
        type="error"
        show-icon
        :closable="false"
        class="mb"
      />

      <div v-if="showOnboardingGuide" class="onboarding-card mb">
        <div class="onboarding-head">
          <div class="onboarding-title">
            <strong>新手使用引导</strong>
            <InfoTip
              :items="[
                '首次使用建议按顺序完成节点账号绑定或申请，确保算力计费与权限正常识别。',
                '点击右上角“公告”图标可随时查看最新公告和用户准则。',
                '收起后可随时点击本页右上角“新手引导”重新打开。',
              ]"
            />
          </div>
          <el-button size="small" text @click="dismissOnboardingGuide">我已了解</el-button>
        </div>
        <div class="onboarding-steps">
          <div class="onboarding-step">
            <div class="step-index">1</div>
            <div class="step-content">
              <div class="step-title">
                <span>查看公告与用户准则</span>
                <InfoTip content="了解平台计费规则、存储规范与最新维护通知，入口统一位于页面右上角“公告”。" />
              </div>
              <div class="step-actions">
                <el-button size="small" plain @click="openNoticeDrawer('announcements')">打开公告</el-button>
                <el-button size="small" text @click="openNoticeDrawer('guideline')">用户准则</el-button>
              </div>
            </div>
          </div>
          <div class="onboarding-step" :class="{ 'is-done': accountCount > 0 }">
            <div class="step-index">{{ accountCount > 0 ? "✓" : "2" }}</div>
            <div class="step-content">
              <div class="step-title">
                <span>{{ accountCount > 0 ? `已关联 ${accountCount} 个节点账号` : "关联计算节点账号" }}</span>
                <InfoTip
                  :items="[
                    '已有可 SSH 登录的节点账号：前往“节点账号”使用“绑定已有节点账号”完成验证。',
                    '从未分配过节点账号：前往“节点账号”切换到“新生申请节点账号”提交申请。',
                  ]"
                />
              </div>
              <div class="step-actions">
                <el-button size="small" type="primary" plain @click="goAccounts('existing')">
                  {{ accountCount > 0 ? "管理节点账号" : "去绑定已有账号" }}
                </el-button>
                <el-button v-if="accountCount === 0" size="small" text @click="goAccounts('open')">新生申请</el-button>
              </div>
            </div>
          </div>
          <div class="onboarding-step">
            <div class="step-index">3</div>
            <div class="step-content">
              <div class="step-title">
                <span>查看用量与安全设置</span>
                <InfoTip content="可在“我的用量”按节点和日期查看 GPU/CPU 消耗，在“个人资料”中完善信息或开启 2FA。" />
              </div>
              <div class="step-actions">
                <el-button size="small" plain @click="goNodes">我的节点</el-button>
                <el-button size="small" plain @click="goUsage">我的用量</el-button>
                <el-button size="small" text @click="goProfile">个人资料</el-button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div v-else-if="resp && accountCount === 0" class="unmapped-banner mb">
        <div class="unmapped-banner-main">
          <span>尚未关联计算节点账号，系统暂时无法准确识别你的节点使用。</span>
          <InfoTip content="已有节点账号可直接发起验证绑定；从未分配过节点账号请提交新生申请。" tone="warning" />
        </div>
        <div class="unmapped-banner-actions">
          <el-button size="small" type="danger" plain @click="goAccounts('existing')">去绑定 / 申请</el-button>
        </div>
      </div>

      <div v-if="resp && !isMobile" class="balance-summary-grid mb">
        <div class="summary-tile summary-tile-primary">
          <div class="summary-label">
            <span>总可用积分</span>
            <InfoTip content="总可用积分 = 通用积分 + 结转积分 + 充值积分 + 节点专属积分。" />
          </div>
          <div class="summary-value">{{ fmt2(resp.total_balance ?? (usableBalance + (resp.exclusive_balance ?? 0))) }}</div>
        </div>
        <div class="summary-tile">
          <div class="summary-label"><span>通用积分</span></div>
          <div class="summary-value">{{ fmt2(resp.general_balance ?? resp.balance) }}</div>
        </div>
        <div class="summary-tile">
          <div class="summary-label"><span>结转积分</span></div>
          <div class="summary-value">{{ fmt2(resp.carryover_balance ?? 0) }}</div>
        </div>
        <div class="summary-tile">
          <div class="summary-label">
            <span>充值积分</span>
            <InfoTip content="充值积分不过期，优先用于抵扣欠费或在通用/结转积分用完后消耗。" />
          </div>
          <div class="summary-value">{{ fmt2(resp.topup_balance ?? 0) }}</div>
        </div>
        <div class="summary-tile">
          <div class="summary-label">
            <span>专属积分</span>
            <InfoTip content="仅在指定节点消费时抵扣，不参与通用预警阈值计算。" />
          </div>
          <div class="summary-value">{{ fmt2(resp.exclusive_balance ?? 0) }}</div>
        </div>
      </div>
      <div v-if="isMobile && resp" class="mobile-balance-hero">
        <div class="mobile-balance-top">
          <div>
            <span class="mobile-balance-label">总可用积分</span>
            <strong class="mobile-balance-total">{{ fmt2(resp.total_balance ?? (usableBalance + (resp.exclusive_balance ?? 0))) }}</strong>
          </div>
          <el-tag :type="tagType(resp.status)" effect="dark">{{ statusLabel(resp.status) }}</el-tag>
        </div>
        <div class="mobile-balance-grid">
          <div class="mobile-balance-cell">
            <span>通用积分</span>
            <b>{{ fmt2(resp.general_balance ?? resp.balance) }}</b>
          </div>
          <div class="mobile-balance-cell">
            <span>结转积分</span>
            <b>{{ fmt2(resp.carryover_balance ?? 0) }}</b>
          </div>
          <div class="mobile-balance-cell">
            <span>充值积分</span>
            <b>{{ fmt2(resp.topup_balance ?? 0) }}</b>
          </div>
          <div class="mobile-balance-cell">
            <span>专属积分</span>
            <b>{{ fmt2(resp.exclusive_balance ?? 0) }}</b>
          </div>
        </div>
      </div>

      <el-card style="margin-bottom: 12px">
        <template #header>
          <div class="row">
            <div>
              <b>积分新增记录</b>
              <el-tag v-if="pointsUnreadCount > 0" type="danger" style="margin-left: 8px">
                新增 {{ pointsUnreadCount }} 条
              </el-tag>
              <el-tag v-if="pointsUnreadAmount > 0" type="success" style="margin-left: 8px">
                新增 {{ fmt2(pointsUnreadAmount) }} 分
              </el-tag>
            </div>
            <el-button size="small" :disabled="pointsUnreadCount <= 0" @click="markPointsSeen">标记已读</el-button>
          </div>
        </template>
        <div v-if="pointsRecords.length === 0" class="empty-tip">暂无积分新增记录</div>
        <div v-else-if="isMobile" class="mobile-record-list">
          <div v-for="(row, idx) in pointsRecords.slice(0, 30)" :key="row.recharge_id ?? idx" class="mobile-record-item">
            <div class="mobile-record-head">
              <span class="mobile-record-method">{{ pointsMethodLabel(row.method) }}</span>
              <span :class="Number(row.amount || 0) >= 0 ? 'delta-plus' : 'delta-minus'">
                {{ Number(row.amount || 0) >= 0 ? "+" : "" }}{{ fmt2(row.amount || 0) }}
              </span>
            </div>
            <div class="mobile-record-meta">{{ fmtTime(row.created_at) }}</div>
            <div v-if="row.reason" class="mobile-record-reason">{{ row.reason }}</div>
          </div>
        </div>
        <template v-else>
        <el-table :data="recordsPager.rows" stripe size="small">
          <el-table-column label="时间" width="180">
            <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
          </el-table-column>
          <el-table-column label="类型" width="180">
            <template #default="{ row }">{{ pointsMethodLabel(row.method) }}</template>
          </el-table-column>
          <el-table-column label="积分变动" width="140">
            <template #default="{ row }">
              <span :class="Number(row.amount || 0) >= 0 ? 'delta-plus' : 'delta-minus'">
                {{ Number(row.amount || 0) >= 0 ? "+" : "" }}{{ fmt2(row.amount || 0) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="管理员备注" min-width="280">
            <template #default="{ row }">{{ row.reason || "-" }}</template>
          </el-table-column>
        </el-table>
        <TablePager :pager="recordsPager" />
        </template>
      </el-card>

      <el-descriptions v-if="resp" :column="isMobile ? 1 : 2" border>
        <el-descriptions-item label="用户名">{{ resp.username }}</el-descriptions-item>
        <el-descriptions-item label="通用积分">{{ fmt2(resp.general_balance ?? resp.balance) }}</el-descriptions-item>
        <el-descriptions-item label="结转积分">{{ fmt2(resp.carryover_balance ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="充值积分（不过期）">{{ fmt2(resp.topup_balance ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="节点专属积分">{{ fmt2(resp.exclusive_balance ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="总可用积分">{{ fmt2(resp.total_balance ?? (usableBalance + (resp.exclusive_balance ?? 0))) }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="tagType(resp.status)">{{ statusLabel(resp.status) }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="预警阈值">{{ fmt2(resp.warning_threshold_points ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="每月最大欠费上限">{{ fmt2(resp.monthly_max_overdraft_limit ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="当前欠费">{{ fmt2(resp.current_overdraft_points ?? 0) }}</el-descriptions-item>
        <el-descriptions-item label="节点账号映射数">{{ accountCount }}</el-descriptions-item>
        <el-descriptions-item label="平台账号创建时间">{{ fmtTime(resp.account_created_at || "") }}</el-descriptions-item>
        <el-descriptions-item label="当月剩余积分">{{ fmt2(resp.month_remaining_points ?? resp.balance) }}</el-descriptions-item>
        <el-descriptions-item label="本月已使用积分">{{ fmt2(resp.month_used_points ?? 0) }}</el-descriptions-item>
        <el-descriptions-item :label="totalUsedPointsLabel">{{ fmt2(resp.total_used_points ?? 0) }}</el-descriptions-item>
      </el-descriptions>
      <el-card v-if="exclusiveRows.length > 0" style="margin-top: 12px">
        <template #header><b>节点专属积分明细</b></template>
        <el-table :data="exclusiveRows" stripe size="small">
          <el-table-column prop="node_id" label="节点编号" width="140" />
          <el-table-column label="专属积分余额" width="160">
            <template #default="{ row }">{{ fmt2(row.balance) }}</template>
          </el-table-column>
          <el-table-column prop="updated_by" label="最后调整人" width="140" />
          <el-table-column label="更新时间" min-width="180">
            <template #default="{ row }">{{ fmtTime(row.updated_at) }}</template>
          </el-table-column>
        </el-table>
      </el-card>
      <el-card v-if="pointsRequests.length > 0" style="margin-top: 12px">
        <template #header>
          <div class="row">
            <div class="title-group">
              <b>我的积分申请</b>
              <InfoTip content="提交后由管理员或授权高级用户审核，审批通过后将自动入账。" />
            </div>
            <el-button size="small" type="primary" plain :disabled="hasPendingPointsRequest" @click="openPointsRequestDialog">
              {{ hasPendingPointsRequest ? "有待审核申请" : "发起申请" }}
            </el-button>
          </div>
        </template>
        <el-table :data="pointsRequests" stripe size="small">
          <el-table-column prop="request_id" label="ID" width="70" />
          <el-table-column label="类型" width="130">
            <template #default="{ row }">
              {{ row.points_type === "node_exclusive" ? `节点专属(${row.node_id || "-"})` : "通用积分" }}
            </template>
          </el-table-column>
          <el-table-column label="申请额度" width="110">
            <template #default="{ row }">{{ fmt2(row.requested_amount) }}</template>
          </el-table-column>
          <el-table-column label="实批额度" width="110">
            <template #default="{ row }">{{ row.approved_amount != null ? fmt2(row.approved_amount) : "-" }}</template>
          </el-table-column>
          <el-table-column prop="category" label="用途" width="120" />
          <el-table-column prop="reason" label="申请理由" min-width="180" />
          <el-table-column label="状态" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="pointsReqTag(row.status)">{{ pointsReqLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="审批备注" min-width="160">
            <template #default="{ row }">{{ row.review_note || "-" }}</template>
          </el-table-column>
          <el-table-column label="提交时间" width="160">
            <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
          </el-table-column>
        </el-table>
      </el-card>
    </el-card>

    <el-dialog v-model="pointsReqDialogVisible" title="申请积分" width="500px">
      <el-form label-position="top">
        <el-form-item label="积分类型" required>
          <el-radio-group v-model="pointsReqForm.pointsType">
            <el-radio-button value="general">通用积分</el-radio-button>
            <el-radio-button value="node_exclusive" :disabled="mappedNodeIds.length === 0">节点专属积分</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="pointsReqForm.pointsType === 'node_exclusive'" label="目标节点" required>
          <el-select v-model="pointsReqForm.nodeId" placeholder="请选择已绑定节点" style="width: 100%">
            <el-option v-for="nid in mappedNodeIds" :key="nid" :label="nid" :value="nid" />
          </el-select>
        </el-form-item>
        <el-form-item label="申请额度" required>
          <el-input-number v-model="pointsReqForm.requestedAmount" :min="1" :max="100000" :step="50" style="width: 200px" />
        </el-form-item>
        <el-form-item label="用途分类" required>
          <el-select v-model="pointsReqForm.category" style="width: 100%">
            <el-option label="论文投稿冲刺" value="论文投稿冲刺" />
            <el-option label="课题组项目" value="课题组项目" />
            <el-option label="课程实验" value="课程实验" />
            <el-option label="其他" value="其他" />
          </el-select>
        </el-form-item>
        <el-form-item label="申请理由" required>
          <el-input
            v-model="pointsReqForm.reason"
            type="textarea"
            :rows="3"
            maxlength="400"
            show-word-limit
            placeholder="请简述实验任务、预计耗时或所需算力说明"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="pointsReqDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="pointsReqSubmitting" @click="submitPointsRequest">提交申请</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { ElMessage } from "element-plus";
import TablePager from "../../components/TablePager.vue";
import InfoTip from "../../components/InfoTip.vue";
import { useClientPager } from "../../lib/pager";
import { ApiClient, type BalanceResp, type PointsOperationRecord, type PointsRequest } from "../../lib/api";
import { settingsState } from "../../lib/settingsStore";
import { useRouter } from "vue-router";
import { authState } from "../../lib/authStore";
import { formatServerDate, formatServerDateTime, getServerTodayDateText } from "../../lib/time";
import { deviceState } from "../../lib/device";

const isMobile = computed(() => deviceState.isMobile);

const loading = ref(false);
const error = ref("");
const resp = ref<BalanceResp | null>(null);
const accountCount = ref(0);
const mappedNodeIds = ref<string[]>([]);
const pointsRequests = ref<PointsRequest[]>([]);
const pointsReqDialogVisible = ref(false);
const pointsReqSubmitting = ref(false);
const pointsReqForm = reactive({
  pointsType: "general" as "general" | "node_exclusive",
  nodeId: "",
  requestedAmount: 200,
  category: "课题组项目",
  reason: "",
});
const hasPendingPointsRequest = computed(() => pointsRequests.value.some((r) => r.status === "pending"));
const pointsRecords = ref<PointsOperationRecord[]>([]);
const recordsPager = useClientPager(() => pointsRecords.value, { size: 10 });
const pointsUnreadCount = ref(0);
const pointsUnreadAmount = ref(0);
const pointsLatestRechargeID = ref(0);
const router = useRouter();

function twoFactorDismissKey(): string {
  const u = String(authState.username || "").trim().toLowerCase() || "anonymous";
  return `gpuops_2fa_prompt_dismissed_${u}`;
}

function onboardingDismissKey(): string {
  const u = String(authState.username || "").trim().toLowerCase() || "anonymous";
  return `gpuops_onboarding_dismissed_${u}`;
}

function loadFlag(key: string): boolean {
  try {
    return String(localStorage.getItem(key) || "").trim() === "1";
  } catch {
    return false;
  }
}

const twoFactorDismissed = ref(loadFlag(twoFactorDismissKey()));
const onboardingDismissed = ref(loadFlag(onboardingDismissKey()));
const onboardingManualOpen = ref(false);

const showTwoFactorPrompt = computed(() => {
  if (!authState.authenticated) return false;
  if (authState.twoFactorEnabled) return false;
  if ((authState as any).passkeyCount > 0) return false;
  return !twoFactorDismissed.value;
});

const showOnboardingGuide = computed(() => {
  if (onboardingManualOpen.value) return true;
  if (onboardingDismissed.value) return false;
  return resp.value !== null && accountCount.value === 0;
});

function dismissTwoFactorPrompt() {
  twoFactorDismissed.value = true;
  try {
    localStorage.setItem(twoFactorDismissKey(), "1");
  } catch {
    // ignore
  }
}

function dismissOnboardingGuide() {
  onboardingDismissed.value = true;
  onboardingManualOpen.value = false;
  try {
    localStorage.setItem(onboardingDismissKey(), "1");
  } catch {
    // ignore
  }
}

function toggleOnboardingGuide() {
  if (showOnboardingGuide.value) {
    dismissOnboardingGuide();
  } else {
    onboardingManualOpen.value = true;
  }
}

function openNoticeDrawer(tab: "announcements" | "guideline") {
  window.dispatchEvent(new CustomEvent("gpuops-open-notice-drawer", { detail: { tab } }));
}

function goAccounts(tab?: "existing" | "open") {
  router.push(tab ? { path: "/user/accounts", query: { tab } } : "/user/accounts");
}

function goUsage() {
  router.push("/user/usage");
}

function goNodes() {
  router.push("/user/nodes");
}

function pointsReqTag(status: string) {
  if (status === "approved") return "success";
  if (status === "rejected") return "danger";
  return "warning";
}

function pointsReqLabel(status: string): string {
  if (status === "approved") return "已通过";
  if (status === "rejected") return "已驳回";
  return "待审核";
}

function openPointsRequestDialog() {
  if (hasPendingPointsRequest.value) {
    ElMessage.warning("你当前已有待审核的积分申请，请等待处理后再提交");
    return;
  }
  pointsReqForm.pointsType = "general";
  pointsReqForm.nodeId = mappedNodeIds.value[0] || "";
  pointsReqForm.requestedAmount = 200;
  pointsReqForm.category = "课题组项目";
  pointsReqForm.reason = "";
  pointsReqDialogVisible.value = true;
}

async function submitPointsRequest() {
  if (pointsReqForm.pointsType === "node_exclusive" && !pointsReqForm.nodeId) {
    ElMessage.warning("请选择目标节点");
    return;
  }
  if (!pointsReqForm.reason.trim()) {
    ElMessage.warning("请填写申请理由");
    return;
  }
  pointsReqSubmitting.value = true;
  try {
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    await client.userCreatePointsRequest({
      points_type: pointsReqForm.pointsType,
      node_id: pointsReqForm.pointsType === "node_exclusive" ? pointsReqForm.nodeId : "",
      requested_amount: Number(pointsReqForm.requestedAmount || 0),
      category: pointsReqForm.category,
      reason: pointsReqForm.reason.trim(),
    });
    pointsReqDialogVisible.value = false;
    ElMessage.success("积分申请已提交，等待管理员审核");
    await query();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  } finally {
    pointsReqSubmitting.value = false;
  }
}

function fmt2(v: number): string {
  return Number(v || 0).toFixed(2);
}

function fmtTime(v: string): string {
  return formatServerDateTime(v);
}

function pointsMethodLabel(method: string): string {
  const m = String(method || "").trim();
  if (m === "monthly_reset") return "月初通用积分重置";
  if (m === "monthly_carryover_reset") return "月初结转积分重置";
  if (m === "points_adjust_plus") return "管理员单用户加分";
  if (m === "points_adjust_carry_plus") return "管理员单用户结转加分";
  if (m === "points_adjust_node_plus") return "管理员单用户节点专属加分";
  if (m === "points_adjust_topup_plus") return "管理员充值（不过期）";
  if (m === "topup_debt_repay") return "充值抵扣欠费";
  if (m === "points_batch_plus" || m === "points_batch_grant") return "管理员全体加分";
  if (m === "points_batch_carry_plus") return "管理员全体结转加分";
  if (m === "points_batch_node_plus") return "管理员全体节点专属加分";
  if (m === "points_batch_topup_plus") return "管理员全体充值（不过期）";
  if (m === "points_batch_filtered_plus") return "管理员筛选批量加分";
  if (m === "points_batch_filtered_carry_plus") return "管理员筛选批量结转加分";
  if (m === "points_batch_filtered_node_plus") return "管理员筛选批量节点专属加分";
  if (m === "points_batch_filtered_topup_plus") return "管理员筛选批量充值（不过期）";
  if (m === "points_batch_filtered_set") return "管理员筛选批量设定通用积分";
  if (m === "points_batch_filtered_set_carry") return "管理员筛选批量设定结转积分";
  if (m === "points_batch_filtered_set_node") return "管理员筛选批量设定节点专属积分";
  if (m === "points_batch_filtered_set_topup") return "管理员筛选批量设定充值积分";
  return m || "-";
}

function pointsSeenKey(): string {
  const u = String(authState.username || "").trim() || "anonymous";
  return `gpuops_seen_points_recharge_id_${u}`;
}

function loadSeenRechargeID(): number {
  try {
    const raw = String(localStorage.getItem(pointsSeenKey()) || "").trim();
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) return 0;
    return Math.floor(n);
  } catch {
    return 0;
  }
}

function saveSeenRechargeID(v: number) {
  const n = Number(v || 0);
  if (!Number.isFinite(n) || n <= 0) return;
  try {
    localStorage.setItem(pointsSeenKey(), String(Math.floor(n)));
    window.dispatchEvent(new CustomEvent("gpuops-points-seen", { detail: { latest_recharge_id: Math.floor(n) } }));
  } catch {
    // ignore
  }
}

function markPointsSeen() {
  if (pointsLatestRechargeID.value <= 0) return;
  saveSeenRechargeID(pointsLatestRechargeID.value);
  pointsUnreadCount.value = 0;
  pointsUnreadAmount.value = 0;
}

function tagType(status: string) {
  if (status === "normal") return "success";
  if (status === "warning") return "warning";
  if (status === "limited") return "danger";
  if (status === "blocked") return "danger";
  return "info";
}

function statusLabel(status: string): string {
  if (status === "normal") return "正常";
  if (status === "warning") return "预警";
  if (status === "limited") return "受限";
  if (status === "blocked") return resp.value?.manual_blocked ? "已拉黑" : "欠费受限";
  return status || "未知";
}

function statusAlertType(status: string): "success" | "warning" | "error" | "info" {
  if (status === "normal") return "success";
  if (status === "warning") return "warning";
  if (status === "limited" || status === "blocked") return "error";
  return "info";
}

const statusReason = computed(() => {
  const s = String(resp.value?.status || "").trim();
  if (!s) return "";
  if (s === "normal") return "账号状态正常，可正常使用";
  if (s === "warning") {
    return "积分余额偏低，请及时充值";
  }
  if (s === "limited") return "已触发限速，仍可登录但性能受限";
  if (s === "blocked") {
    if (resp.value?.manual_blocked) {
      return "管理员已将该账号加入平台黑名单";
    }
    return resp.value?.overdraft_exceeded
      ? "已超过欠费上限：GPU 已禁用，CPU 已限速，并触发一次性清进程"
      : "已欠费但未超过欠费上限：当前主要执行限速"
  }
  return "";
});

const exclusiveRows = computed(() => resp.value?.exclusive_balances ?? []);
// 限速与预警按可用积分（通用 + 结转 + 充值）判定，节点专属积分只在对应节点计入。
const usableBalance = computed(() => {
  const r = resp.value;
  if (!r) return 0;
  return Number(r.general_balance ?? r.balance ?? 0) + Number(r.carryover_balance ?? 0) + Number(r.topup_balance ?? 0);
});

const totalUsedPointsLabel = computed(() => {
  const from = formatServerDate(resp.value?.account_created_at || "");
  const to = getServerTodayDateText();
  if (!resp.value || from === "-") return "累计使用积分";
  return `累计使用积分（${from} 至 ${to}）`;
});

async function query() {
  loading.value = true;
  error.value = "";
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const seenID = loadSeenRechargeID();
    const [balanceResp, ac, pointResp, reqResp] = await Promise.all([
      client.userMyBalance(),
      client.userAccounts(),
      client.userMyPointsIncrements({ sinceId: seenID, limit: 200 }),
      client.userPointsRequests().catch(() => ({ items: [] as PointsRequest[] })),
    ]);
    resp.value = balanceResp;
    const acRows = ac.accounts ?? [];
    accountCount.value = acRows.length;
    mappedNodeIds.value = Array.from(new Set(acRows.map((x) => String(x.node_id || "").trim()).filter(Boolean)));
    pointsRecords.value = pointResp.records ?? [];
    pointsRequests.value = reqResp.items ?? [];
    pointsUnreadCount.value = Number(pointResp.unread_count || 0);
    pointsUnreadAmount.value = Number(pointResp.unread_amount || 0);
    pointsLatestRechargeID.value = Number(pointResp.latest_recharge_id || 0);
  } catch (e: any) {
    error.value = e?.body ? `${e.message}\n${e.body}` : (e?.message ?? String(e));
  } finally {
    loading.value = false;
  }
}

function goProfile() {
  router.push("/user/profile");
}

query();
</script>

<style scoped>
.balance-card {
  min-height: 420px;
}
.row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.title-group { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mb { margin-bottom: 12px; }
.empty-tip { color: #64748b; font-size: 13px; }
.delta-plus { color: #15803d; font-weight: 700; }
.delta-minus { color: #b91c1c; font-weight: 700; }
.twofa-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border: 1px solid #fde68a;
  border-radius: 10px;
  background: #fffbeb;
  color: #92400e;
  font-size: 13.5px;
}
.twofa-banner-main,
.twofa-banner-actions,
.unmapped-banner-main,
.unmapped-banner-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.unmapped-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border: 1px solid #fecaca;
  border-radius: 10px;
  background: #fef2f2;
  color: #991b1b;
  font-size: 13.5px;
}
.onboarding-card {
  padding: 14px 16px;
  border: 1px solid #dbeafe;
  border-radius: 12px;
  background: linear-gradient(180deg, #f8fbff 0%, #f1f7ff 100%);
}
.onboarding-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.onboarding-title {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 14.5px;
  color: #0f172a;
}
.onboarding-steps {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}
.onboarding-step {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #ffffff;
}
.onboarding-step.is-done {
  border-color: #bbf7d0;
  background: #f0fdf4;
}
.step-index {
  width: 24px;
  height: 24px;
  border-radius: 999px;
  flex: 0 0 auto;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 700;
  color: #1d4ed8;
  background: #dbeafe;
}
.onboarding-step.is-done .step-index {
  color: #15803d;
  background: #dcfce7;
}
.step-content {
  min-width: 0;
  flex: 1;
}
.step-title {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 13.5px;
  font-weight: 600;
  color: #0f172a;
  margin-bottom: 8px;
}
.step-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.balance-summary-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}
.summary-tile {
  padding: 12px 14px;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #f8fafc;
}
.summary-tile-primary {
  border-color: #bfdbfe;
  background: linear-gradient(135deg, #eff6ff 0%, #f8fafc 100%);
}
.summary-label {
  display: flex;
  align-items: center;
  gap: 2px;
  font-size: 12.5px;
  color: #64748b;
}
.summary-value {
  margin-top: 6px;
  font-size: 20px;
  font-weight: 700;
  color: #0f172a;
  font-variant-numeric: tabular-nums;
}
.summary-tile-primary .summary-value {
  color: #1d4ed8;
}
.mobile-balance-hero {
  margin-bottom: 12px;
  padding: 14px;
  border-radius: 14px;
  background: linear-gradient(135deg, #1d4ed8 0%, #2563eb 100%);
  color: #ffffff;
}
.mobile-balance-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}
.mobile-balance-label {
  display: block;
  font-size: 12px;
  opacity: 0.86;
}
.mobile-balance-total {
  display: block;
  margin-top: 4px;
  font-size: 28px;
  line-height: 1.1;
  letter-spacing: -0.03em;
  font-variant-numeric: tabular-nums;
}
.mobile-balance-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-top: 12px;
}
.mobile-balance-cell {
  padding: 9px 10px;
  border-radius: 10px;
  background: rgba(255, 255, 255, 0.14);
}
.mobile-balance-cell span {
  display: block;
  font-size: 11px;
  opacity: 0.85;
}
.mobile-balance-cell b {
  display: block;
  margin-top: 3px;
  font-size: 15px;
  font-variant-numeric: tabular-nums;
}
.mobile-record-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.mobile-record-item {
  padding: 10px 12px;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #f8fafc;
}
.mobile-record-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.mobile-record-method {
  color: #0f172a;
  font-size: 13px;
  font-weight: 650;
}
.mobile-record-meta {
  margin-top: 3px;
  color: #64748b;
  font-size: 11.5px;
}
.mobile-record-reason {
  margin-top: 4px;
  color: #334155;
  font-size: 12px;
  line-height: 1.4;
}
@media (max-width: 900px) {
  .row,
  .twofa-banner,
  .unmapped-banner {
    flex-wrap: wrap;
  }
  .onboarding-steps {
    grid-template-columns: 1fr;
  }
  .balance-summary-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>

<template>
  <div class="user-fun-page">
    <el-card class="user-fun-card nodes-card">
      <template #header>
        <div class="head">
          <div class="title-group">
            <h2 class="user-fun-head-title">
              <span>我的节点</span>
              <InfoTip
                :width="380"
                :items="[
                  '仅展示你已成功绑定且生效的计算节点实时状态，不披露未绑定节点、成员名单或他人进程隐私。',
                  '用卡声明与约卡默认双盲匿名：默认仅支持节点内匿名广播或针对匿名用卡声明发起借卡。',
                  '仅当对方点击“同意借卡”回应沟通后，双方才会在该节点互相解锁真实身份；婉拒则继续保持匿名。',
                ]"
              />
            </h2>
            <el-tag v-if="pendingIncomingCount > 0" type="danger" size="small">
              待回复约卡 {{ pendingIncomingCount }}
            </el-tag>
          </div>
          <el-space>
            <el-button :loading="loading" type="primary" @click="reload">刷新</el-button>
          </el-space>
        </div>
      </template>

      <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />

      <div v-if="pendingIncomingRequests.length > 0" class="incoming-box mb">
        <div class="incoming-head">
          <strong>待处理的同节点约卡通知</strong>
          <InfoTip content="未建立沟通前对方保持匿名；点击“同意让出”后双方将在本节点互认身份，点“暂不方便”则继续保持匿名。" />
        </div>
        <div v-for="req in pendingIncomingRequests" :key="req.id" class="incoming-item">
          <div class="incoming-main">
            <div class="incoming-title">
              <el-tag size="small" type="primary" effect="plain">{{ req.node_id }}</el-tag>
              <strong>{{ req.from_display_name || "同节点匿名同学" }}</strong>
              <el-tag v-if="req.identity_revealed" size="small" type="success" effect="plain">已互认</el-tag>
              <el-tag v-else size="small" type="info" effect="plain">匿名</el-tag>
              <span>申请使用 {{ formatGpuList(req.gpu_indices) }}，预计 {{ req.duration_hours }} 小时</span>
            </div>
            <div v-if="req.message" class="incoming-msg">{{ req.message }}</div>
          </div>
          <div class="incoming-actions">
            <el-button size="small" type="success" plain @click="respondRequest(req, 'accept')">同意让出</el-button>
            <el-button size="small" type="warning" plain @click="respondRequest(req, 'decline')">暂不方便</el-button>
          </div>
        </div>
      </div>

      <div v-if="!loading && nodes.length === 0" class="empty-nodes">
        <div class="empty-nodes-title">暂未绑定计算节点</div>
        <el-button type="primary" plain @click="goAccounts">前往节点账号绑定或申请</el-button>
      </div>

      <div v-for="node in nodes" :key="node.node_id" class="node-panel mb">
        <div class="node-head">
          <div class="node-head-left">
            <strong class="node-id">{{ node.node_id }}</strong>
            <el-tag :type="node.online ? 'success' : 'info'" size="small" effect="light">
              {{ node.online ? "在线" : "离线" }}
            </el-tag>
            <el-tag size="small" effect="plain">账号：{{ node.local_username }}</el-tag>
            <el-tag v-if="node.billing_enabled === false" size="small" type="success" effect="plain">免费节点</el-tag>
            <el-tag v-else size="small" type="info" effect="plain">
              GPU {{ fmtPrice(node.effective_gpu_price_per_minute) }}/分
            </el-tag>
            <InfoTip
              :items="[
                `CPU：${node.cpu_model || '-'}（${node.cpu_count || 0} 核）`,
                `GPU：${node.gpu_model || '-'} × ${node.gpu_count || 0}`,
                `最近心跳：${node.last_heartbeat_at ? fmtTime(node.last_heartbeat_at) : '-'}`,
                node.billing_enabled === false
                  ? '计费：当前节点免费，不扣除积分。'
                  : `单价：GPU ${fmtPrice(node.effective_gpu_price_per_minute)} 积分/卡分钟，CPU ${fmtPrice(node.effective_cpu_price_per_core_minute)} 积分/核分钟`,
              ]"
            />
          </div>
          <div class="node-head-actions">
            <el-button v-if="node.ssh_host" size="small" plain @click="copySSH(node)">复制 SSH</el-button>
            <el-button size="small" type="primary" plain @click="openNoticeDialog(node)">广播用卡声明</el-button>
            <el-button size="small" plain @click="openRequestDialog(node)">广播约卡</el-button>
          </div>
        </div>

        <div class="node-metrics">
          <div class="metric-chip">
            <span class="metric-label">空闲 GPU</span>
            <strong>{{ idleGpuCount(node) }} / {{ node.gpus.length }}</strong>
          </div>
          <div class="metric-chip">
            <span class="metric-label">CPU 负载</span>
            <strong>{{ fmtPct(node.cpu_percent_sum) }}</strong>
          </div>
          <div v-if="node.memory_total_mb && node.memory_total_mb > 0" class="metric-chip">
            <span class="metric-label">整机内存</span>
            <strong>{{ fmtGB(node.memory_used_mb) }} / {{ fmtGB(node.memory_total_mb) }} GB</strong>
          </div>
          <div v-if="node.home_quota_hard_mb && node.home_quota_hard_mb > 0" class="metric-chip">
            <span class="metric-label">我的配额</span>
            <strong>{{ fmtGB(node.home_quota_used_mb) }} / {{ fmtGB(node.home_quota_hard_mb) }} GB</strong>
          </div>
          <div v-for="m in (node.disk_mounts || []).slice(0, 2)" :key="m.mountpoint" class="metric-chip">
            <span class="metric-label">存储 {{ m.mountpoint }}</span>
            <strong>{{ Number(m.used_gb || 0).toFixed(0) }} / {{ Number(m.total_gb || 0).toFixed(0) }} GB</strong>
          </div>
        </div>

        <div v-if="node.gpus.length === 0" class="empty-tip">暂无可见 GPU 实时状态</div>
        <div v-else class="gpu-grid">
          <div
            v-for="gpu in node.gpus"
            :key="gpu.index"
            class="gpu-card"
            :class="{ 'is-idle': gpu.idle, 'is-exclusive-other': gpu.exclusive_other }"
          >
            <div class="gpu-card-head">
              <div class="gpu-title">
                <strong>GPU {{ gpu.index }}</strong>
                <span class="gpu-model">{{ gpu.name || node.gpu_model || "GPU" }}</span>
              </div>
              <el-tag v-if="gpu.exclusive_mine" size="small" type="primary" effect="light">我的独享</el-tag>
              <el-tag v-else-if="gpu.exclusive_other" size="small" type="info" effect="light">他人独享</el-tag>
              <el-tag v-else-if="gpu.idle" size="small" type="success" effect="light">空闲可用</el-tag>
              <el-tag v-else size="small" type="warning" effect="light">使用中</el-tag>
            </div>

            <div class="gpu-mem-row">
              <span>显存</span>
              <span>{{ fmtGB(gpu.memory_used_mb) }} / {{ fmtGB(gpu.memory_total_mb) }} GB</span>
            </div>
            <el-progress
              :percentage="memPercent(gpu)"
              :stroke-width="7"
              :show-text="false"
              :status="memPercent(gpu) > 85 ? 'exception' : gpu.idle ? 'success' : undefined"
            />
            <div class="gpu-stats-row">
              <span>算力 {{ Math.round(gpu.utilization_percent || 0) }}%</span>
              <span v-if="gpu.temperature_c">{{ Math.round(gpu.temperature_c) }}°C</span>
              <span>任务数 {{ gpu.compute_processes || 0 }}</span>
            </div>

            <div v-if="gpuNotices(node, gpu.index).length > 0" class="gpu-notice-list">
              <div v-for="n in gpuNotices(node, gpu.index)" :key="n.id" class="gpu-notice-item">
                <div class="gpu-notice-top">
                  <span class="gpu-notice-user">
                    {{ n.display_name || (n.is_mine ? "我" : "同节点匿名成员") }}
                    <el-tag v-if="!n.is_mine && n.identity_revealed" size="small" type="success" effect="plain" style="margin-left: 4px">已互认</el-tag>
                  </span>
                  <span class="gpu-notice-remain">{{ remainingText(n.expires_at) }}</span>
                </div>
                <div class="gpu-notice-meta">
                  <el-tag v-if="n.task_type" size="small" effect="plain">{{ n.task_type }}</el-tag>
                  <span v-if="n.note" class="gpu-notice-note">{{ n.note }}</span>
                </div>
                <div class="gpu-notice-actions">
                  <template v-if="n.is_mine">
                    <el-button size="small" link type="primary" @click="extendNotice(node, n)">续期 4h</el-button>
                    <el-button size="small" link type="success" @click="releaseNotice(node, n)">提前释放</el-button>
                  </template>
                  <template v-else-if="n.allow_request">
                    <el-button size="small" link type="primary" @click="openRequestDialog(node, gpu.index, n)">
                      申请用卡
                    </el-button>
                  </template>
                </div>
              </div>
            </div>
            <div v-else-if="!gpu.exclusive_other" class="gpu-card-foot">
              <el-button size="small" link type="primary" @click="openNoticeDialog(node, gpu.index)">声明用卡</el-button>
              <el-button v-if="!gpu.idle" size="small" link @click="openRequestDialog(node, gpu.index)">同节点约卡</el-button>
            </div>
          </div>
        </div>
      </div>

      <el-card v-if="gpuRequests.length > 0" class="requests-card">
        <template #header>
          <div class="head">
            <div class="title-group">
              <strong>同节点约卡记录</strong>
              <InfoTip content="展示你发出及收到的同节点显卡协商记录，不展示其他节点的请求。" />
            </div>
          </div>
        </template>
        <el-table :data="gpuRequests" stripe size="small">
          <el-table-column prop="node_id" label="节点" width="110" />
          <el-table-column label="方向" width="90">
            <template #default="{ row }">
              <el-tag size="small" :type="row.is_outgoing ? 'info' : 'primary'" effect="plain">
                {{ row.is_outgoing ? "我发出" : "发给我" }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="对方" min-width="160">
            <template #default="{ row }">
              <span>
                {{
                  row.is_outgoing
                    ? (row.replied_by_display_name || row.to_display_name || (row.is_broadcast ? "同节点广播" : "用卡声明发布者（匿名）"))
                    : (row.from_display_name || "同节点匿名同学")
                }}
              </span>
              <el-tag v-if="row.identity_revealed" size="small" type="success" effect="plain" style="margin-left: 6px">已互认</el-tag>
              <el-tag v-else size="small" type="info" effect="plain" style="margin-left: 6px">匿名</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="显卡与时长" min-width="150">
            <template #default="{ row }">{{ formatGpuList(row.gpu_indices) }} · {{ row.duration_hours }}h</template>
          </el-table-column>
          <el-table-column prop="message" label="说明" min-width="180" />
          <el-table-column label="状态" width="100">
            <template #default="{ row }">
              <el-tag size="small" :type="reqStatusTag(row.status)">{{ reqStatusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="回复" min-width="160">
            <template #default="{ row }">{{ row.reply_message || "-" }}</template>
          </el-table-column>
          <el-table-column label="时间" width="160">
            <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="160">
            <template #default="{ row }">
              <template v-if="row.can_respond">
                <el-button size="small" link type="success" @click="respondRequest(row, 'accept')">同意</el-button>
                <el-button size="small" link type="warning" @click="respondRequest(row, 'decline')">婉拒</el-button>
              </template>
              <el-button
                v-else-if="row.is_outgoing && row.status === 'pending'"
                size="small"
                link
                type="danger"
                @click="respondRequest(row, 'cancel')"
              >
                撤回
              </el-button>
              <span v-else>-</span>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </el-card>

    <el-dialog v-model="noticeDialogVisible" title="发布用卡声明" width="500px">
      <el-form label-position="top">
        <el-form-item label="目标节点">
          <el-input :model-value="noticeForm.nodeId" disabled />
        </el-form-item>
        <el-form-item label="使用显卡" required>
          <el-select v-model="noticeForm.gpuIndices" multiple placeholder="请选择显卡编号" style="width: 100%">
            <el-option
              v-for="g in activeDialogNode?.gpus || []"
              :key="g.index"
              :label="`GPU ${g.index}（${g.name || 'GPU'}）`"
              :value="g.index"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="预计使用时长（小时）" required>
          <el-radio-group v-model="noticeForm.durationHours" style="margin-bottom: 8px">
            <el-radio-button :value="2">2h</el-radio-button>
            <el-radio-button :value="6">6h</el-radio-button>
            <el-radio-button :value="12">12h</el-radio-button>
            <el-radio-button :value="24">24h</el-radio-button>
            <el-radio-button :value="48">48h</el-radio-button>
          </el-radio-group>
          <el-input-number v-model="noticeForm.durationHours" :min="0.5" :max="168" :step="1" style="width: 160px; margin-left: 8px" />
        </el-form-item>
        <el-form-item label="任务类型">
          <el-select v-model="noticeForm.taskType" style="width: 100%">
            <el-option label="模型训练" value="模型训练" />
            <el-option label="推理评测" value="推理评测" />
            <el-option label="调试验证" value="调试验证" />
            <el-option label="其他任务" value="其他任务" />
          </el-select>
        </el-form-item>
        <el-form-item label="补充备注（同节点可见）">
          <el-input v-model="noticeForm.note" maxlength="200" show-word-limit placeholder="例如：实验跑完会提前释放" />
        </el-form-item>
        <el-form-item>
          <el-checkbox v-model="noticeForm.allowRequest">允许同节点同学向我发起约卡协商</el-checkbox>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="noticeDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="submitNotice">发布声明</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="requestDialogVisible" :title="requestForm.noticeId > 0 ? '匿名借卡协商' : '发起同节点广播约卡'" width="500px">
      <el-form label-position="top">
        <el-form-item label="目标节点">
          <el-input :model-value="requestForm.nodeId" disabled />
        </el-form-item>
        <el-form-item v-if="requestForm.noticeId > 0" label="通知对象">
          <el-input :model-value="requestForm.targetLabel" disabled />
        </el-form-item>
        <el-form-item v-else-if="(activeDialogNode?.peers || []).length > 0" label="通知方式">
          <el-select v-model="requestForm.toUsername" clearable placeholder="默认匿名广播给同节点成员，或选择已互认同学" style="width: 100%">
            <el-option
              v-for="p in activeDialogNode?.peers || []"
              :key="p.username"
              :label="`${p.display_name || p.username}（已互认）`"
              :value="p.username"
            />
          </el-select>
        </el-form-item>
        <el-form-item v-else label="通知方式">
          <el-input model-value="同节点匿名广播（对方回应同意后双方互认身份）" disabled />
        </el-form-item>
        <el-form-item label="希望使用的显卡" required>
          <el-select v-model="requestForm.gpuIndices" multiple placeholder="请选择显卡编号" style="width: 100%">
            <el-option
              v-for="g in activeDialogNode?.gpus || []"
              :key="g.index"
              :label="`GPU ${g.index}（${g.name || 'GPU'}）`"
              :value="g.index"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="预计使用时长（小时）" required>
          <el-input-number v-model="requestForm.durationHours" :min="0.5" :max="168" :step="0.5" style="width: 180px" />
        </el-form-item>
        <el-form-item label="协商说明" required>
          <el-input
            v-model="requestForm.message"
            type="textarea"
            :rows="3"
            maxlength="300"
            show-word-limit
            placeholder="例如：想借用 2 小时跑一下评测，用完马上释放"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="requestDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="submitRequest">发送通知</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from "vue";
import { useRouter } from "vue-router";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  ApiClient,
  type NodeGPUNotice,
  type NodeGPURequest,
  type UserLiveGPU,
  type UserLiveNode,
} from "../../lib/api";
import { settingsState } from "../../lib/settingsStore";
import { authState } from "../../lib/authStore";
import { formatServerDateTime, toServerEpochMs } from "../../lib/time";
import { writeClipboardText } from "../../lib/clipboard";
import InfoTip from "../../components/InfoTip.vue";

const router = useRouter();
const loading = ref(false);
const submitting = ref(false);
const error = ref("");
const nodes = ref<UserLiveNode[]>([]);
const gpuRequests = ref<NodeGPURequest[]>([]);
const pendingIncomingCount = ref(0);
const noticeDialogVisible = ref(false);
const requestDialogVisible = ref(false);
const activeDialogNode = ref<UserLiveNode | null>(null);
let refreshTimer: ReturnType<typeof setInterval> | null = null;

const noticeForm = reactive({
  nodeId: "",
  gpuIndices: [] as number[],
  durationHours: 6,
  taskType: "模型训练",
  note: "",
  allowRequest: true,
});

const requestForm = reactive({
  nodeId: "",
  noticeId: 0,
  toUsername: "",
  targetLabel: "",
  gpuIndices: [] as number[],
  durationHours: 2,
  message: "",
});

const pendingIncomingRequests = computed(() => gpuRequests.value.filter((r) => r.can_respond));

function client() {
  return new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
}

function fmtTime(v?: string | null): string {
  return v ? formatServerDateTime(v) : "-";
}

function fmtGB(mb?: number | null): string {
  const n = Number(mb || 0);
  if (!Number.isFinite(n) || n <= 0) return "0.0";
  return (n / 1024).toFixed(1);
}

function fmtPct(v?: number | null): string {
  const n = Number(v || 0);
  if (!Number.isFinite(n)) return "-";
  return `${n.toFixed(1)}%`;
}

function fmtPrice(v?: number | null): string {
  const n = Number(v || 0);
  if (!Number.isFinite(n)) return "-";
  return n.toFixed(4);
}

function memPercent(gpu: UserLiveGPU): number {
  const total = Number(gpu.memory_total_mb || 0);
  if (total <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((Number(gpu.memory_used_mb || 0) / total) * 100)));
}

function idleGpuCount(node: UserLiveNode): number {
  return (node.gpus || []).filter((g) => g.idle && !g.exclusive_other).length;
}

function gpuNotices(node: UserLiveNode, gpuIndex: number): NodeGPUNotice[] {
  return (node.notices || []).filter((n) => Array.isArray(n.gpu_indices) && n.gpu_indices.includes(gpuIndex));
}

function formatGpuList(indices?: number[]): string {
  if (!Array.isArray(indices) || indices.length === 0) return "任意空闲卡";
  return indices.map((i) => `GPU ${i}`).join(", ");
}

function remainingText(expiresAt: string): string {
  const diffMs = toServerEpochMs(expiresAt) - Date.now();
  if (!Number.isFinite(diffMs) || diffMs <= 0) return "即将到期";
  const mins = Math.ceil(diffMs / 60000);
  if (mins < 60) return `余 ${mins} 分钟`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `余 ${hours}h ${remMins}m` : `余 ${hours}h`;
}

function reqStatusTag(status: string) {
  if (status === "accepted") return "success";
  if (status === "declined") return "warning";
  if (status === "cancelled") return "info";
  return "primary";
}

function reqStatusLabel(status: string): string {
  if (status === "accepted") return "已同意";
  if (status === "declined") return "暂不方便";
  if (status === "cancelled") return "已撤回";
  return "待回复";
}

function goAccounts() {
  router.push("/user/accounts");
}

async function copySSH(node: UserLiveNode) {
  const cmd = `ssh ${node.local_username}@${node.ssh_host}`;
  try {
    await writeClipboardText(cmd);
    ElMessage.success("已复制 SSH 命令");
  } catch {
    ElMessage.error("复制失败，请手动复制");
  }
}

function openNoticeDialog(node: UserLiveNode, preselectGpu?: number) {
  activeDialogNode.value = node;
  noticeForm.nodeId = node.node_id;
  noticeForm.gpuIndices = preselectGpu !== undefined ? [preselectGpu] : [];
  noticeForm.durationHours = 6;
  noticeForm.taskType = "模型训练";
  noticeForm.note = "";
  noticeForm.allowRequest = true;
  noticeDialogVisible.value = true;
}

function openRequestDialog(node: UserLiveNode, preselectGpu?: number, notice?: NodeGPUNotice) {
  activeDialogNode.value = node;
  requestForm.nodeId = node.node_id;
  requestForm.noticeId = notice?.id || 0;
  requestForm.toUsername = notice ? "" : "";
  requestForm.targetLabel = notice
    ? notice.identity_revealed && notice.display_name
      ? `${notice.display_name}（已互认）`
      : "用卡声明发布者（匿名，对方同意后互认身份）"
    : "";
  requestForm.gpuIndices = preselectGpu !== undefined ? [preselectGpu] : [];
  requestForm.durationHours = 2;
  requestForm.message = "";
  requestDialogVisible.value = true;
}

async function submitNotice() {
  if (noticeForm.gpuIndices.length === 0) {
    ElMessage.warning("请至少选择一张显卡");
    return;
  }
  submitting.value = true;
  try {
    await client().userCreateNodeGPUNotice(noticeForm.nodeId, {
      gpu_indices: noticeForm.gpuIndices,
      duration_hours: Number(noticeForm.durationHours || 6),
      task_type: noticeForm.taskType,
      note: noticeForm.note.trim(),
      allow_request: noticeForm.allowRequest,
    });
    noticeDialogVisible.value = false;
    ElMessage.success("已发布用卡声明");
    await reload();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  } finally {
    submitting.value = false;
  }
}

async function releaseNotice(node: UserLiveNode, notice: NodeGPUNotice) {
  try {
    await client().userReleaseNodeGPUNotice(node.node_id, notice.id);
    ElMessage.success("已提前释放用卡声明");
    await reload();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  }
}

async function extendNotice(node: UserLiveNode, notice: NodeGPUNotice) {
  try {
    await client().userExtendNodeGPUNotice(node.node_id, notice.id, 4);
    ElMessage.success("已续期 4 小时");
    await reload();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  }
}

async function submitRequest() {
  if (requestForm.gpuIndices.length === 0) {
    ElMessage.warning("请至少选择一张显卡");
    return;
  }
  if (!requestForm.message.trim()) {
    ElMessage.warning("请填写简短的协商说明");
    return;
  }
  submitting.value = true;
  try {
    await client().userCreateNodeGPURequest(requestForm.nodeId, {
      ...(requestForm.noticeId > 0 ? { notice_id: requestForm.noticeId } : {}),
      to_username: requestForm.toUsername,
      gpu_indices: requestForm.gpuIndices,
      duration_hours: Number(requestForm.durationHours || 2),
      message: requestForm.message.trim(),
    });
    requestDialogVisible.value = false;
    ElMessage.success("已发送同节点约卡通知");
    await reload();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  } finally {
    submitting.value = false;
  }
}

async function respondRequest(req: NodeGPURequest, action: "accept" | "decline" | "cancel") {
  let replyMessage = "";
  if (action === "accept" || action === "decline") {
    try {
      const { value } = await ElMessageBox.prompt(
        action === "accept" ? "可附带简短说明（如：现在可以用，已停掉任务）" : "请说明预计释放时间或原因",
        action === "accept" ? "同意让出显卡" : "回复暂不方便",
        {
          confirmButtonText: "确认",
          cancelButtonText: "取消",
          inputValue: action === "accept" ? "好的，现在可以用" : "",
        },
      );
      replyMessage = String(value || "").trim();
    } catch {
      return;
    }
  }
  try {
    await client().userRespondNodeGPURequest(req.id, action, replyMessage);
    ElMessage.success(action === "cancel" ? "已撤回约卡请求" : "已回复对方");
    await reload();
  } catch (e: any) {
    ElMessage.error(e?.message ?? String(e));
  }
}

async function reload() {
  loading.value = true;
  error.value = "";
  try {
    const [liveResp, reqResp] = await Promise.all([
      client().userNodesLive(),
      client().userNodeGPURequests(),
    ]);
    nodes.value = liveResp.nodes ?? [];
    gpuRequests.value = reqResp.items ?? [];
    pendingIncomingCount.value = Number(reqResp.pending_incoming_count || 0);
    window.dispatchEvent(
      new CustomEvent("gpuops-gpu-requests-updated", {
        detail: { pending_incoming_count: pendingIncomingCount.value },
      }),
    );
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  } finally {
    loading.value = false;
  }
}

onMounted(() => {
  void reload();
  refreshTimer = setInterval(() => {
    if (document.visibilityState === "visible") {
      void reload();
    }
  }, 30000);
});

onUnmounted(() => {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
});
</script>

<style scoped>
.nodes-card {
  min-height: 460px;
}
.head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.title-group {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.mb {
  margin-bottom: 14px;
}
.empty-tip {
  color: #64748b;
  font-size: 13px;
  padding: 12px 0;
}
.empty-nodes {
  padding: 40px 16px;
  text-align: center;
}
.empty-nodes-title {
  font-size: 15px;
  color: #475569;
  margin-bottom: 12px;
}
.incoming-box {
  padding: 12px 14px;
  border: 1px solid #fecaca;
  border-radius: 12px;
  background: #fef2f2;
}
.incoming-head {
  display: flex;
  align-items: center;
  gap: 4px;
  color: #991b1b;
  font-size: 14px;
  margin-bottom: 8px;
}
.incoming-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-radius: 8px;
  background: #ffffff;
  border: 1px solid #fee2e2;
  margin-top: 6px;
  flex-wrap: wrap;
}
.incoming-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 13.5px;
  color: #0f172a;
}
.incoming-msg {
  margin-top: 4px;
  font-size: 12.5px;
  color: #475569;
}
.incoming-actions {
  display: flex;
  gap: 6px;
}
.node-panel {
  border: 1px solid #e2e8f0;
  border-radius: 14px;
  padding: 14px 16px;
  background: rgba(255, 255, 255, 0.85);
}
.node-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}
.node-head-left,
.node-head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.node-id {
  font-size: 16px;
  color: #0f172a;
}
.node-metrics {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}
.metric-chip {
  padding: 6px 10px;
  border-radius: 8px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  font-size: 12.5px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.metric-label {
  color: #64748b;
}
.gpu-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
  gap: 12px;
}
.gpu-card {
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 12px;
  background: #ffffff;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.gpu-card.is-idle {
  border-color: #bbf7d0;
  background: linear-gradient(180deg, #ffffff 0%, #f0fdf4 100%);
}
.gpu-card.is-exclusive-other {
  opacity: 0.78;
}
.gpu-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.gpu-title {
  display: flex;
  align-items: baseline;
  gap: 6px;
  min-width: 0;
}
.gpu-model {
  font-size: 12px;
  color: #64748b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.gpu-mem-row,
.gpu-stats-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: #475569;
  font-variant-numeric: tabular-nums;
}
.gpu-notice-list {
  margin-top: 2px;
  padding-top: 8px;
  border-top: 1px dashed #e2e8f0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.gpu-notice-item {
  padding: 6px 8px;
  border-radius: 8px;
  background: #eff6ff;
  border: 1px solid #dbeafe;
  font-size: 12px;
}
.gpu-notice-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.gpu-notice-user {
  font-weight: 600;
  color: #1e3a8a;
}
.gpu-notice-remain {
  color: #2563eb;
  font-weight: 600;
}
.gpu-notice-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 4px;
}
.gpu-notice-note {
  color: #334155;
}
.gpu-notice-actions {
  margin-top: 4px;
  display: flex;
  gap: 8px;
}
.gpu-card-foot {
  margin-top: auto;
  padding-top: 4px;
  display: flex;
  gap: 10px;
}
.requests-card {
  margin-top: 14px;
}
</style>

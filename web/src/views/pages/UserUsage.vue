<template>
  <div class="user-fun-page">
    <el-card class="user-fun-card usage-card">
      <template #header>
        <div class="row">
          <h2 class="user-fun-head-title">
            我的用量
            <InfoTip
              :items="[
                '图表与下方明细表实时联动，修改筛选条件会同步重算各时段与节点占比。',
                '如果你发现某台节点没有记录，请先在“节点账号”里补全映射。',
              ]"
            />
          </h2>
          <el-button :loading="loading" type="primary" @click="query">刷新</el-button>
        </div>
      </template>

      <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />

      <div class="kpi-grid mb">
        <div class="kpi-card kpi-primary" style="--delay: 0ms">
          <div class="kpi-label">筛选区间总消耗</div>
          <div class="kpi-value">{{ fmt2(totalCost) }} <span class="kpi-unit">积分</span></div>
          <div class="kpi-sub">GPU {{ fmt2(gpuCost) }} · CPU {{ fmt2(cpuCost) }}</div>
        </div>
        <div class="kpi-card" style="--delay: 60ms">
          <div class="kpi-label">GPU 消耗占比</div>
          <div class="kpi-value">{{ gpuCostRatio }}%</div>
          <div class="kpi-bar-track">
            <div class="kpi-bar-fill" :style="{ width: `${gpuCostRatio}%` }" />
          </div>
        </div>
        <div class="kpi-card" style="--delay: 120ms">
          <div class="kpi-label">活跃节点数</div>
          <div class="kpi-value">{{ activeNodeCount }}</div>
          <div class="kpi-sub">高峰时段：{{ peakHourLabel }}</div>
        </div>
        <div class="kpi-card" style="--delay: 180ms">
          <div class="kpi-label">命中记录数</div>
          <div class="kpi-value">{{ filteredRecords.length }}</div>
          <div class="kpi-sub">已加载 {{ records.length }} 条采样</div>
        </div>
      </div>

      <div class="charts-grid mb">
        <section class="chart-panel">
          <div class="chart-head">
            <div class="chart-title">
              <strong>时段用量分布</strong>
              <InfoTip content="悬停柱状条可查看该时段的 GPU 与 CPU 积分明细，点击切换按日趋势或 24 小时时段分布。" />
            </div>
            <el-radio-group v-model="barMode" size="small">
              <el-radio-button value="day">按日趋势</el-radio-button>
              <el-radio-button value="hour">24h 时段</el-radio-button>
            </el-radio-group>
          </div>

          <div v-if="barBuckets.length === 0" class="chart-empty">当前筛选条件下暂无用量数据</div>
          <div v-else class="bar-chart-wrap" @mouseleave="hoveredBarIndex = -1">
            <div v-if="hoveredBar" class="bar-tooltip">
              <div class="tooltip-title">{{ hoveredBar.fullLabel }}</div>
              <div class="tooltip-row"><span>总消耗</span><strong>{{ fmt2(hoveredBar.total) }}</strong></div>
              <div class="tooltip-row"><i class="dot dot-gpu" /><span>GPU</span><b>{{ fmt2(hoveredBar.gpu) }}</b></div>
              <div class="tooltip-row"><i class="dot dot-cpu" /><span>CPU</span><b>{{ fmt2(hoveredBar.cpu) }}</b></div>
              <div class="tooltip-row"><span>采样数</span><b>{{ hoveredBar.count }}</b></div>
            </div>

            <div class="bar-plot" :key="`${barMode}-${filteredRecords.length}`">
              <div
                v-for="(bucket, idx) in barBuckets"
                :key="bucket.key"
                class="bar-col"
                :class="{ 'is-hovered': hoveredBarIndex === idx }"
                @mouseenter="hoveredBarIndex = idx"
                @click="hoveredBarIndex = idx"
              >
                <div class="bar-track">
                  <div class="bar-stack" :style="{ height: `${bucket.heightPct}%`, '--bar-delay': `${Math.min(idx * 22, 320)}ms` }">
                    <div
                      v-if="bucket.cpu > 0"
                      class="bar-seg bar-seg-cpu"
                      :style="{ height: `${bucket.cpuSharePct}%` }"
                    />
                    <div
                      v-if="bucket.gpu > 0"
                      class="bar-seg bar-seg-gpu"
                      :style="{ height: `${bucket.gpuSharePct}%` }"
                    />
                  </div>
                </div>
                <span class="bar-xlabel">{{ bucket.shortLabel }}</span>
              </div>
            </div>

            <div class="chart-legend-inline">
              <span><i class="dot dot-gpu" />GPU 积分</span>
              <span><i class="dot dot-cpu" />CPU 积分</span>
            </div>
          </div>
        </section>

        <section class="chart-panel">
          <div class="chart-head">
            <div class="chart-title">
              <strong>消耗构成占比</strong>
              <InfoTip content="悬停环形扇区或图例可高亮对应项；按节点视图下点击图例可直接筛选该节点明细。" />
            </div>
            <el-radio-group v-model="pieMode" size="small">
              <el-radio-button value="node">按节点</el-radio-button>
              <el-radio-button value="type">GPU / CPU</el-radio-button>
            </el-radio-group>
          </div>

          <div v-if="pieSlices.length === 0" class="chart-empty">当前筛选条件下暂无占比数据</div>
          <div v-else class="donut-layout" @mouseleave="hoveredPieIndex = -1">
            <div class="donut-svg-wrap">
              <svg viewBox="0 0 180 180" class="donut-svg" aria-label="消耗构成环形图">
                <circle cx="90" cy="90" r="64" fill="none" stroke="#e2e8f0" stroke-width="20" />
                <circle
                  v-for="(slice, idx) in pieSlices"
                  :key="slice.key"
                  cx="90"
                  cy="90"
                  r="64"
                  fill="none"
                  :stroke="slice.color"
                  :stroke-width="hoveredPieIndex === idx ? 25 : 20"
                  :stroke-dasharray="`${slice.dashLen} ${DONUT_CIRCUMFERENCE - slice.dashLen}`"
                  :stroke-dashoffset="slice.dashOffset"
                  stroke-linecap="butt"
                  class="donut-seg"
                  :class="{ 'is-dimmed': hoveredPieIndex !== -1 && hoveredPieIndex !== idx }"
                  @mouseenter="hoveredPieIndex = idx"
                  @click="onPieSliceClick(slice)"
                />
              </svg>
              <div class="donut-center">
                <span class="donut-center-label">{{ hoveredPie ? hoveredPie.label : "总消耗" }}</span>
                <strong class="donut-center-value">
                  {{ hoveredPie ? `${hoveredPie.pct.toFixed(1)}%` : fmt2(totalCost) }}
                </strong>
                <span class="donut-center-sub">
                  {{ hoveredPie ? `${fmt2(hoveredPie.value)} 积分` : "积分" }}
                </span>
              </div>
            </div>

            <div class="donut-legend">
              <button
                v-for="(slice, idx) in pieSlices"
                :key="slice.key"
                type="button"
                class="legend-item"
                :class="{ 'is-active': hoveredPieIndex === idx }"
                @mouseenter="hoveredPieIndex = idx"
                @click="onPieSliceClick(slice)"
              >
                <span class="legend-left">
                  <i class="legend-dot" :style="{ background: slice.color }" />
                  <span class="legend-name">{{ slice.label }}</span>
                </span>
                <span class="legend-right">
                  <b>{{ fmt2(slice.value) }}</b>
                  <small>{{ slice.pct.toFixed(1) }}%</small>
                </span>
              </button>
            </div>
          </div>
        </section>
      </div>

      <el-form inline class="filter-bar">
        <el-form-item label="条数">
          <el-input-number v-model="limit" :min="1" :max="5000" @change="query" />
        </el-form-item>
        <el-form-item label="节点筛选">
          <el-input v-model="nodeKeyword" clearable placeholder="按节点编号筛选" style="width: 150px" />
        </el-form-item>
        <el-form-item label="节点账号筛选">
          <el-input v-model="localKeyword" clearable placeholder="按节点账号筛选" style="width: 150px" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="usageType" style="width: 120px">
            <el-option label="全部" value="all" />
            <el-option label="GPU记录" value="gpu" />
            <el-option label="CPU记录" value="cpu" />
          </el-select>
        </el-form-item>
        <el-form-item label="日期区间">
          <el-date-picker
            v-model="usageRange"
            type="daterange"
            value-format="YYYY-MM-DD"
            range-separator="至"
            start-placeholder="开始日期"
            end-placeholder="结束日期"
            :disabled-date="usageRangeDisabledDate"
          />
        </el-form-item>
        <el-form-item>
          <el-button @click="resetFilters">重置筛选</el-button>
        </el-form-item>
      </el-form>

      <el-table :data="usagePager.rows" stripe>
        <el-table-column prop="timestamp" label="时间" width="190" :formatter="tableTimeFormatter" />
        <el-table-column prop="node_id" label="节点" width="120" />
        <el-table-column prop="local_username" label="节点账号" width="160" />
        <el-table-column prop="billing_username" label="平台账号" width="160" />
        <el-table-column label="CPU%" width="90">
          <template #default="{ row }">{{ fmt2(row.cpu_percent) }}</template>
        </el-table-column>
        <el-table-column label="内存" width="110">
          <template #default="{ row }">{{ fmtMemory(row.memory_mb) }}</template>
        </el-table-column>
        <el-table-column label="积分消耗" width="100">
          <template #default="{ row }">{{ fmt2(row.cost) }}</template>
        </el-table-column>
        <el-table-column label="GPU 明细" min-width="320">
          <template #default="{ row, $index }">
            <div v-if="parseGpuItems(row).length > 0" class="gpu-chip-list">
              <span
                v-for="(item, gIdx) in visibleGpuItems(row, $index)"
                :key="`${gIdx}-${item.gpuId}-${item.busId}`"
                class="gpu-chip"
                :title="item.busId ? `Bus: ${item.busId}` : undefined"
              >
                <span class="gpu-chip-id">GPU {{ item.gpuId }}</span>
                <span v-if="item.model" class="gpu-chip-model">{{ item.model }}</span>
                <span v-if="item.memoryMB > 0" class="gpu-chip-mem">{{ fmtMemory(item.memoryMB) }}</span>
              </span>
              <el-button
                v-if="parseGpuItems(row).length > GPU_CHIP_PREVIEW_COUNT"
                link
                type="primary"
                class="gpu-toggle"
                @click="toggleGpuExpand(row, $index)"
              >
                {{ isGpuExpanded(row, $index) ? "收起" : `+${parseGpuItems(row).length - GPU_CHIP_PREVIEW_COUNT} 张` }}
              </el-button>
            </div>
            <el-tag v-else-if="isCpuOnlyRow(row)" size="small" type="info" effect="plain">仅 CPU</el-tag>
            <div v-else class="gpu-cell">
              <span class="gpu-text">{{ gpuDisplayText(row, $index) }}</span>
              <el-button
                v-if="hasLongGpuUsage(row)"
                link
                type="primary"
                class="gpu-toggle"
                @click="toggleGpuExpand(row, $index)"
              >
                {{ isGpuExpanded(row, $index) ? "收起" : "展开" }}
              </el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <TablePager :pager="usagePager" />
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { ApiClient, type UsageRecord } from "../../lib/api";
import { settingsState } from "../../lib/settingsStore";
import {
  formatServerDate,
  formatServerDateTime,
  getServerTodayDateText,
  toServerDateEndEpochMs,
  toServerDateStartEpochMs,
  toServerEpochMs,
} from "../../lib/time";
import InfoTip from "../../components/InfoTip.vue";
import TablePager from "../../components/TablePager.vue";
import { useClientPager } from "../../lib/pager";

const loading = ref(false);
const error = ref("");
const records = ref<UsageRecord[]>([]);
const limit = ref(500);
const nodeKeyword = ref("");
const localKeyword = ref("");
const usageType = ref<"all" | "gpu" | "cpu">("all");
const usageRange = ref<string[]>([]);
const gpuExpandedKeys = ref<Set<string>>(new Set());
const gpuPreviewChars = 80;
const GPU_CHIP_PREVIEW_COUNT = 2;

type ParsedGpuItem = {
  gpuId: number;
  model: string;
  busId: string;
  memoryMB: number;
};

function fmtMemory(mb?: number | null): string {
  const v = Number(mb ?? 0);
  if (!Number.isFinite(v) || v <= 0) return "0 MB";
  if (v >= 1024) return `${(v / 1024).toFixed(1)} GB`;
  return `${Math.round(v)} MB`;
}

function shortGpuModel(raw: string): string {
  return String(raw || "")
    .replace(/^NVIDIA\s+GeForce\s+/i, "")
    .replace(/^NVIDIA\s+/i, "")
    .trim();
}

function parseGpuItems(row: UsageRecord): ParsedGpuItem[] {
  const raw = String(row.gpu_usage ?? "").trim();
  if (!raw || raw === "-" || raw === "[]" || raw === "null") return [];
  if (!raw.startsWith("[") && !raw.startsWith("{")) return [];
  try {
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed) ? parsed : [parsed];
    const out: ParsedGpuItem[] = [];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const idRaw = item.gpu_id ?? item.gpu_index ?? item.index;
      const gpuId = Number.isFinite(Number(idRaw)) ? Number(idRaw) : out.length;
      const model = shortGpuModel(String(item.gpu_model ?? item.model ?? item.name ?? ""));
      const busId = String(item.gpu_bus_id ?? item.bus_id ?? "").trim();
      const memRaw = item.memory_mb ?? item.mem_mb ?? item.memory_used_mb ?? 0;
      const memoryMB = Number.isFinite(Number(memRaw)) ? Math.max(0, Number(memRaw)) : 0;
      out.push({ gpuId, model, busId, memoryMB });
    }
    return out;
  } catch {
    return [];
  }
}

function isCpuOnlyRow(row: UsageRecord): boolean {
  const raw = String(row.gpu_usage ?? "").trim();
  return !raw || raw === "-" || raw === "[]" || raw === "null";
}

function visibleGpuItems(row: UsageRecord, index: number): ParsedGpuItem[] {
  const items = parseGpuItems(row);
  if (items.length <= GPU_CHIP_PREVIEW_COUNT || isGpuExpanded(row, index)) return items;
  return items.slice(0, GPU_CHIP_PREVIEW_COUNT);
}

const barMode = ref<"day" | "hour">("day");
const pieMode = ref<"node" | "type">("node");
const hoveredBarIndex = ref(-1);
const hoveredPieIndex = ref(-1);

const DONUT_RADIUS = 64;
const DONUT_CIRCUMFERENCE = 2 * Math.PI * DONUT_RADIUS;
const PIE_PALETTE = ["#2563eb", "#0891b2", "#7c3aed", "#059669", "#d97706", "#e11d48", "#4f46e5", "#0d9488"];

function fmt2(v: number): string {
  return Number(v ?? 0).toFixed(2);
}

function tableTimeFormatter(_: unknown, __: unknown, cellValue: unknown): string {
  return formatServerDateTime(String(cellValue ?? ""));
}

function gpuUsageText(row: UsageRecord): string {
  const text = String(row.gpu_usage ?? "").trim();
  return text || "-";
}

function gpuRowKey(row: UsageRecord, index: number): string {
  return [
    String(row.timestamp ?? ""),
    String(row.node_id ?? ""),
    String(row.local_username ?? ""),
    String(row.billing_username ?? ""),
    String(row.pid ?? ""),
    String(index),
  ].join("|");
}

function hasLongGpuUsage(row: UsageRecord): boolean {
  return gpuUsageText(row).length > gpuPreviewChars;
}

function isGpuExpanded(row: UsageRecord, index: number): boolean {
  return gpuExpandedKeys.value.has(gpuRowKey(row, index));
}

function gpuDisplayText(row: UsageRecord, index: number): string {
  const text = gpuUsageText(row);
  if (!hasLongGpuUsage(row) || isGpuExpanded(row, index)) return text;
  return `${text.slice(0, gpuPreviewChars)}...`;
}

function toggleGpuExpand(row: UsageRecord, index: number) {
  const key = gpuRowKey(row, index);
  const next = new Set(gpuExpandedKeys.value);
  if (next.has(key)) {
    next.delete(key);
  } else {
    next.add(key);
  }
  gpuExpandedKeys.value = next;
}

function usageRangeDisabledDate(d: Date): boolean {
  return formatServerDate(d) > getServerTodayDateText();
}

function parseDateRangeTextToMS(v: string, endOfDay: boolean): number | null {
  const ms = endOfDay ? toServerDateEndEpochMs(v) : toServerDateStartEpochMs(v);
  return Number.isFinite(ms) ? ms : null;
}

const filteredRecords = computed(() => {
  const nodeKw = String(nodeKeyword.value || "").trim().toLowerCase();
  const localKw = String(localKeyword.value || "").trim().toLowerCase();
  const fromMS = usageRange.value.length === 2 ? parseDateRangeTextToMS(usageRange.value[0], false) : null;
  const toMS = usageRange.value.length === 2 ? parseDateRangeTextToMS(usageRange.value[1], true) : null;
  return records.value.filter((row) => {
    const node = String(row.node_id || "").toLowerCase();
    const local = String(row.local_username || "").toLowerCase();
    if (nodeKw && !node.includes(nodeKw)) return false;
    if (localKw && !local.includes(localKw)) return false;
    if (usageType.value === "gpu" && Number(row.gpu_count || 0) <= 0) return false;
    if (usageType.value === "cpu" && Number(row.gpu_count || 0) > 0) return false;
    if (fromMS != null || toMS != null) {
      const ts = toServerEpochMs(String(row.timestamp || ""));
      if (!Number.isFinite(ts)) return false;
      if (fromMS != null && ts < fromMS) return false;
      if (toMS != null && ts > toMS) return false;
    }
    return true;
  });
});

const usagePager = useClientPager(() => filteredRecords.value);
watch([nodeKeyword, localKeyword, usageType, usageRange], () => {
  usagePager.reset();
  hoveredBarIndex.value = -1;
  hoveredPieIndex.value = -1;
});

const totalCost = computed(() =>
  filteredRecords.value.reduce((acc, row) => acc + Math.max(0, Number(row.cost || 0)), 0),
);
const gpuCost = computed(() =>
  filteredRecords.value.reduce((acc, row) => acc + (Number(row.gpu_count || 0) > 0 ? Math.max(0, Number(row.cost || 0)) : 0), 0),
);
const cpuCost = computed(() => Math.max(0, totalCost.value - gpuCost.value));
const gpuCostRatio = computed(() => (totalCost.value > 0 ? Math.round((gpuCost.value / totalCost.value) * 100) : 0));
const activeNodeCount = computed(() => {
  const s = new Set<string>();
  for (const row of filteredRecords.value) {
    const id = String(row.node_id || "").trim();
    if (id) s.add(id);
  }
  return s.size;
});

function extractHourFromServerTime(ts: string): number {
  const text = formatServerDateTime(ts);
  const m = text.match(/\s(\d{2}):/);
  if (!m) return 0;
  const h = Number(m[1]);
  return Number.isFinite(h) && h >= 0 && h <= 23 ? h : 0;
}

const hourlyBuckets = computed(() => {
  const arr = Array.from({ length: 24 }, (_, hour) => ({
    key: `h-${hour}`,
    shortLabel: hour % 3 === 0 ? `${String(hour).padStart(2, "0")}:00` : "",
    fullLabel: `${String(hour).padStart(2, "0")}:00 - ${String(hour).padStart(2, "0")}:59`,
    gpu: 0,
    cpu: 0,
    total: 0,
    count: 0,
  }));
  for (const row of filteredRecords.value) {
    const h = extractHourFromServerTime(String(row.timestamp || ""));
    const cost = Math.max(0, Number(row.cost || 0));
    if (Number(row.gpu_count || 0) > 0) arr[h].gpu += cost;
    else arr[h].cpu += cost;
    arr[h].total += cost;
    arr[h].count += 1;
  }
  return arr;
});

const peakHourLabel = computed(() => {
  let best = -1;
  let bestTotal = 0;
  hourlyBuckets.value.forEach((b, idx) => {
    if (b.total > bestTotal) {
      bestTotal = b.total;
      best = idx;
    }
  });
  if (best < 0) return "-";
  return `${String(best).padStart(2, "0")}:00-${String((best + 1) % 24).padStart(2, "0")}:00`;
});

const barBuckets = computed(() => {
  type RawBucket = { key: string; shortLabel: string; fullLabel: string; gpu: number; cpu: number; total: number; count: number };
  let raw: RawBucket[] = [];
  if (barMode.value === "hour") {
    raw = filteredRecords.value.length > 0 ? hourlyBuckets.value : [];
  } else {
    const byDay = new Map<string, RawBucket>();
    for (const row of filteredRecords.value) {
      const day = formatServerDate(String(row.timestamp || ""));
      if (!day || day === "-") continue;
      let item = byDay.get(day);
      if (!item) {
        item = { key: day, shortLabel: day.slice(5), fullLabel: day, gpu: 0, cpu: 0, total: 0, count: 0 };
        byDay.set(day, item);
      }
      const cost = Math.max(0, Number(row.cost || 0));
      if (Number(row.gpu_count || 0) > 0) item.gpu += cost;
      else item.cpu += cost;
      item.total += cost;
      item.count += 1;
    }
    raw = Array.from(byDay.values()).sort((a, b) => a.key.localeCompare(b.key)).slice(-14);
  }
  const maxVal = raw.reduce((m, b) => Math.max(m, b.total), 0);
  return raw.map((b) => {
    const heightPct = maxVal > 0 && b.total > 0 ? Math.max(6, Math.round((b.total / maxVal) * 100)) : 0;
    const gpuSharePct = b.total > 0 ? Math.round((b.gpu / b.total) * 100) : 0;
    const cpuSharePct = b.total > 0 ? Math.max(0, 100 - gpuSharePct) : 0;
    return { ...b, heightPct, gpuSharePct, cpuSharePct };
  });
});

const hoveredBar = computed(() => {
  const idx = hoveredBarIndex.value;
  if (idx < 0 || idx >= barBuckets.value.length) return null;
  return barBuckets.value[idx];
});

type PieSlice = {
  key: string;
  label: string;
  value: number;
  pct: number;
  color: string;
  dashLen: number;
  dashOffset: number;
  nodeFilter?: string;
};

const pieSlices = computed<PieSlice[]>(() => {
  const items: { key: string; label: string; value: number; color?: string; nodeFilter?: string }[] = [];
  if (pieMode.value === "type") {
    if (gpuCost.value > 0) items.push({ key: "gpu", label: "GPU 任务", value: gpuCost.value, color: "#2563eb" });
    if (cpuCost.value > 0) items.push({ key: "cpu", label: "CPU 任务", value: cpuCost.value, color: "#06b6d4" });
  } else {
    const byNode = new Map<string, number>();
    for (const row of filteredRecords.value) {
      const node = String(row.node_id || "").trim() || "未知节点";
      byNode.set(node, (byNode.get(node) || 0) + Math.max(0, Number(row.cost || 0)));
    }
    const sorted = Array.from(byNode.entries())
      .filter(([, v]) => v > 0)
      .sort((a, b) => b[1] - a[1]);
    const top = sorted.slice(0, 6);
    const others = sorted.slice(6).reduce((acc, [, v]) => acc + v, 0);
    for (const [node, val] of top) {
      items.push({ key: `node-${node}`, label: node, value: val, nodeFilter: node });
    }
    if (others > 0) {
      items.push({ key: "node-others", label: "其他节点", value: others });
    }
  }
  const sum = items.reduce((acc, x) => acc + x.value, 0);
  if (sum <= 0) return [];
  let offset = 0;
  return items.map((item, idx) => {
    const pct = (item.value / sum) * 100;
    const dashLen = (item.value / sum) * DONUT_CIRCUMFERENCE;
    const slice: PieSlice = {
      key: item.key,
      label: item.label,
      value: item.value,
      pct,
      color: item.color || PIE_PALETTE[idx % PIE_PALETTE.length],
      dashLen,
      dashOffset: -offset,
      nodeFilter: item.nodeFilter,
    };
    offset += dashLen;
    return slice;
  });
});

const hoveredPie = computed(() => {
  const idx = hoveredPieIndex.value;
  if (idx < 0 || idx >= pieSlices.value.length) return null;
  return pieSlices.value[idx];
});

function onPieSliceClick(slice: PieSlice) {
  if (pieMode.value === "node" && slice.nodeFilter) {
    nodeKeyword.value = nodeKeyword.value === slice.nodeFilter ? "" : slice.nodeFilter;
  } else if (pieMode.value === "type") {
    const target = slice.key === "gpu" ? "gpu" : "cpu";
    usageType.value = usageType.value === target ? "all" : target;
  }
}

function resetFilters() {
  nodeKeyword.value = "";
  localKeyword.value = "";
  usageType.value = "all";
  usageRange.value = [];
}

async function query() {
  loading.value = true;
  error.value = "";
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const r = await client.userMyUsage(limit.value);
    records.value = (r.records ?? []).map((x) => ({
      ...x,
      local_username: x.local_username || "-",
      billing_username: x.billing_username || x.username,
    }));
    gpuExpandedKeys.value = new Set();
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  } finally {
    loading.value = false;
  }
}

query();
</script>

<style scoped>
.row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.usage-card { min-height: 560px; }
.mb { margin-bottom: 14px; }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.kpi-card {
  padding: 14px 16px;
  border-radius: 14px;
  border: 1px solid #e2e8f0;
  background: rgba(255, 255, 255, 0.85);
  transition: transform 0.22s ease, box-shadow 0.22s ease, border-color 0.22s ease;
  animation: cardFadeUp 0.42s cubic-bezier(0.22, 1, 0.36, 1) both;
  animation-delay: var(--delay, 0ms);
}
.kpi-card:hover {
  transform: translateY(-2px);
  border-color: #bfdbfe;
  box-shadow: 0 8px 22px rgba(37, 99, 235, 0.08);
}
.kpi-primary {
  border-color: #bfdbfe;
  background: linear-gradient(135deg, #eff6ff 0%, #ffffff 100%);
}
.kpi-label {
  font-size: 12.5px;
  color: #64748b;
}
.kpi-value {
  margin-top: 6px;
  font-size: 24px;
  font-weight: 800;
  color: #0f172a;
  font-variant-numeric: tabular-nums;
}
.kpi-primary .kpi-value {
  color: #1d4ed8;
}
.kpi-unit {
  font-size: 12.5px;
  font-weight: 500;
  color: #64748b;
}
.kpi-sub {
  margin-top: 4px;
  font-size: 12px;
  color: #64748b;
}
.kpi-bar-track {
  margin-top: 8px;
  height: 6px;
  border-radius: 999px;
  background: #e2e8f0;
  overflow: hidden;
}
.kpi-bar-fill {
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, #2563eb, #38bdf8);
  transition: width 0.5s cubic-bezier(0.22, 1, 0.36, 1);
}

.charts-grid {
  display: grid;
  grid-template-columns: 1.35fr 1fr;
  gap: 14px;
}
.chart-panel {
  position: relative;
  padding: 14px 16px;
  border-radius: 14px;
  border: 1px solid #e2e8f0;
  background: rgba(255, 255, 255, 0.88);
  min-height: 270px;
  display: flex;
  flex-direction: column;
}
.chart-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}
.chart-title {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 14.5px;
  color: #0f172a;
}
.chart-empty {
  flex: 1;
  display: grid;
  place-items: center;
  color: #94a3b8;
  font-size: 13.5px;
}

.bar-chart-wrap {
  position: relative;
  flex: 1;
  display: flex;
  flex-direction: column;
}
.bar-tooltip {
  position: absolute;
  top: 0;
  right: 0;
  z-index: 3;
  min-width: 148px;
  padding: 8px 10px;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.92);
  color: #f8fafc;
  font-size: 12px;
  box-shadow: 0 10px 24px rgba(15, 23, 42, 0.22);
  pointer-events: none;
  animation: fadeIn 0.16s ease;
}
.tooltip-title {
  font-weight: 700;
  margin-bottom: 4px;
  color: #93c5fd;
}
.tooltip-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  line-height: 1.55;
}
.bar-plot {
  flex: 1;
  min-height: 175px;
  display: flex;
  align-items: flex-end;
  gap: 6px;
  padding: 12px 4px 2px;
  border-bottom: 1px solid #e2e8f0;
}
.bar-col {
  flex: 1;
  min-width: 0;
  height: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  cursor: pointer;
}
.bar-track {
  width: 100%;
  max-width: 28px;
  height: 150px;
  display: flex;
  align-items: flex-end;
  border-radius: 6px 6px 2px 2px;
  background: rgba(226, 232, 240, 0.36);
  overflow: hidden;
  transition: background-color 0.2s ease;
}
.bar-col.is-hovered .bar-track {
  background: rgba(191, 219, 254, 0.45);
}
.bar-stack {
  width: 100%;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  border-radius: 6px 6px 2px 2px;
  overflow: hidden;
  transform-origin: bottom;
  animation: barGrow 0.55s cubic-bezier(0.22, 1, 0.36, 1) both;
  animation-delay: var(--bar-delay, 0ms);
  transition: filter 0.18s ease, transform 0.18s ease;
}
.bar-col.is-hovered .bar-stack {
  filter: brightness(1.08);
  transform: scaleX(1.06);
}
.bar-seg-gpu {
  background: linear-gradient(180deg, #3b82f6 0%, #1d4ed8 100%);
}
.bar-seg-cpu {
  background: linear-gradient(180deg, #22d3ee 0%, #0891b2 100%);
}
.bar-xlabel {
  margin-top: 6px;
  font-size: 11px;
  color: #64748b;
  white-space: nowrap;
  height: 15px;
}
.chart-legend-inline {
  margin-top: 8px;
  display: flex;
  gap: 14px;
  font-size: 12px;
  color: #475569;
}
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 999px;
  margin-right: 5px;
}
.dot-gpu { background: #2563eb; }
.dot-cpu { background: #0891b2; }

.donut-layout {
  flex: 1;
  display: flex;
  align-items: center;
  gap: 16px;
}
.donut-svg-wrap {
  position: relative;
  width: 176px;
  height: 176px;
  flex: 0 0 auto;
}
.donut-svg {
  width: 100%;
  height: 100%;
  transform: rotate(-90deg);
}
.donut-seg {
  cursor: pointer;
  transition: stroke-width 0.2s ease, opacity 0.2s ease, stroke-dasharray 0.45s ease;
}
.donut-seg.is-dimmed {
  opacity: 0.35;
}
.donut-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  pointer-events: none;
  padding: 0 18px;
}
.donut-center-label {
  font-size: 11.5px;
  color: #64748b;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.donut-center-value {
  font-size: 20px;
  font-weight: 800;
  color: #0f172a;
  line-height: 1.25;
  font-variant-numeric: tabular-nums;
}
.donut-center-sub {
  font-size: 11.5px;
  color: #64748b;
}
.donut-legend {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.legend-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 8px;
  border: 1px solid transparent;
  border-radius: 8px;
  background: #f8fafc;
  cursor: pointer;
  font-size: 12.5px;
  color: #0f172a;
  transition: background-color 0.18s ease, border-color 0.18s ease, transform 0.18s ease;
}
.legend-item:hover,
.legend-item.is-active {
  border-color: #bfdbfe;
  background: #eff6ff;
  transform: translateX(2px);
}
.legend-left {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.legend-dot {
  width: 9px;
  height: 9px;
  border-radius: 999px;
  flex: 0 0 auto;
}
.legend-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.legend-right {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  flex: 0 0 auto;
  font-variant-numeric: tabular-nums;
}
.legend-right small {
  color: #64748b;
}

.filter-bar {
  margin-bottom: 8px;
}
.gpu-chip-list {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.gpu-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid #dbeafe;
  background: linear-gradient(135deg, #eff6ff 0%, #f8fafc 100%);
  font-size: 12px;
  line-height: 1.5;
  color: #1e293b;
}
.gpu-chip-id {
  font-weight: 700;
  color: #1d4ed8;
}
.gpu-chip-model {
  color: #475569;
}
.gpu-chip-mem {
  font-weight: 600;
  color: #0369a1;
  font-variant-numeric: tabular-nums;
}
.gpu-cell {
  display: flex;
  align-items: flex-start;
  gap: 8px;
}
.gpu-text {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  color: #334155;
  line-height: 1.35;
  white-space: pre-wrap;
  word-break: break-all;
}
.gpu-toggle {
  padding: 0;
  height: auto;
  line-height: 1.2;
}

@keyframes cardFadeUp {
  from {
    opacity: 0;
    transform: translateY(8px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}
@keyframes barGrow {
  from {
    transform: scaleY(0);
  }
  to {
    transform: scaleY(1);
  }
}
@keyframes fadeIn {
  from { opacity: 0; }
  to { opacity: 1; }
}

@media (max-width: 1080px) {
  .kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .charts-grid {
    grid-template-columns: 1fr;
  }
}
@media (max-width: 900px) {
  .row { flex-wrap: wrap; }
  .donut-layout {
    flex-direction: column;
  }
  .donut-legend {
    width: 100%;
  }
}
</style>

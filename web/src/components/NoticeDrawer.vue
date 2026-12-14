<template>
  <el-drawer
    :model-value="modelValue"
    :size="isMobile ? '94%' : '560px'"
    :title="t('公告与用户准则', 'Notices & Guidelines')"
    direction="rtl"
    append-to-body
    class="notice-drawer"
    @update:model-value="emit('update:modelValue', $event)"
  >
    <div class="drawer-toolbar">
      <el-tabs v-model="activeTab" class="drawer-tabs">
        <el-tab-pane name="announcements">
          <template #label>
            <span>{{ t("公告通知", "Announcements") }}</span>
            <el-tag v-if="announcements.length > 0" size="small" type="info" class="tab-count">{{ announcements.length }}</el-tag>
          </template>
        </el-tab-pane>
        <el-tab-pane name="guideline" :label="t('用户准则', 'Guidelines')" />
      </el-tabs>
      <el-button size="small" :loading="loading" @click="reload">{{ t("刷新", "Refresh") }}</el-button>
    </div>

    <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />

    <div v-if="activeTab === 'announcements'" v-loading="loading" class="drawer-body">
      <div v-if="!loading && announcements.length === 0" class="empty-tip">{{ t("暂无公告", "No announcements yet") }}</div>
      <div v-for="a in announcements" :key="a.announcement_id" class="ann-item">
        <div class="ann-head">
          <div class="ann-title">
            <el-tag v-if="a.pinned" size="small" type="warning" effect="plain" class="pin-tag">{{ t("置顶", "Pinned") }}</el-tag>
            <span>{{ a.title }}</span>
          </div>
          <div class="ann-time">{{ fmtTime(a.created_at) }}</div>
        </div>
        <div class="md-body" v-html="renderMarkdown(a.content)" />
        <el-link
          v-if="a.attachment_filename"
          type="primary"
          :href="announcementAttachmentUrl(a)"
          target="_blank"
          class="ann-attachment"
        >
          {{ t("下载附件：", "Download attachment: ") }}{{ a.attachment_filename }}
        </el-link>
      </div>
    </div>

    <div v-else v-loading="loading" class="drawer-body">
      <div class="md-body" v-html="renderMarkdown(guidelineContent)" />
    </div>
  </el-drawer>
</template>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { ApiClient, type Announcement } from "../lib/api";
import { settingsState } from "../lib/settingsStore";
import { authState } from "../lib/authStore";
import { renderMarkdown } from "../lib/markdown";
import { formatServerDateTime, toServerEpochMs } from "../lib/time";
import { deviceState } from "../lib/device";
import { pickText } from "../lib/uiLocale";

const props = withDefaults(
  defineProps<{
    modelValue: boolean;
    initialTab?: "announcements" | "guideline";
  }>(),
  {
    initialTab: "announcements",
  },
);

const emit = defineEmits<{
  (e: "update:modelValue", value: boolean): void;
}>();

const isMobile = computed(() => deviceState.isMobile);
const activeTab = ref<"announcements" | "guideline">(props.initialTab);
const loading = ref(false);
const error = ref("");
const guidelineContent = ref("");
const announcements = ref<Announcement[]>([]);

function t(zh: string, en: string): string {
  return pickText(zh, en);
}

function noticeSeenKey(): string {
  const u = String(authState.username || "").trim() || "anonymous";
  return `gpuops_seen_announcement_ts_${u}`;
}

function fmtTime(v: string): string {
  return formatServerDateTime(v);
}

function announcementAttachmentUrl(row: Announcement): string {
  return new ApiClient(settingsState.baseUrl).announcementAttachmentUrl(row.announcement_id);
}

function markAnnouncementSeen(rows: Announcement[]) {
  if (!rows.length) return;
  const latest = rows
    .map((x) => String(x.created_at || "").trim())
    .filter(Boolean)
    .sort((a, b) => toServerEpochMs(a) - toServerEpochMs(b))
    .at(-1);
  if (latest) {
    try {
      localStorage.setItem(noticeSeenKey(), latest);
      window.dispatchEvent(new CustomEvent("gpuops-announcement-seen", { detail: { latest } }));
    } catch {
      // ignore
    }
  }
}

async function reload() {
  loading.value = true;
  error.value = "";
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const [g, a] = await Promise.all([client.guideline(), client.announcements(100)]);
    guidelineContent.value = String(g.content || "").trim() || t("暂无用户准则，请联系管理员。", "No user guidelines configured yet.");
    announcements.value = a.announcements ?? [];
    markAnnouncementSeen(announcements.value);
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  } finally {
    loading.value = false;
  }
}

watch(
  () => props.initialTab,
  (tab) => {
    if (tab === "announcements" || tab === "guideline") {
      activeTab.value = tab;
    }
  },
);

watch(
  () => props.modelValue,
  (open) => {
    if (open) {
      activeTab.value = props.initialTab || "announcements";
      void reload();
    }
  },
);
</script>

<style scoped>
.drawer-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.drawer-tabs {
  flex: 1;
  min-width: 0;
}
.drawer-tabs :deep(.el-tabs__header) {
  margin: 0;
}
.tab-count {
  margin-left: 6px;
}
.mb {
  margin-bottom: 12px;
}
.drawer-body {
  min-height: 200px;
}
.empty-tip {
  color: #64748b;
  font-size: 14px;
  padding: 24px 0;
  text-align: center;
}
.ann-item {
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 12px 14px;
  margin-bottom: 10px;
  background: rgba(248, 250, 252, 0.85);
}
.ann-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 8px;
}
.ann-title {
  font-weight: 700;
  color: #0f172a;
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.pin-tag {
  flex: 0 0 auto;
}
.ann-time {
  color: #64748b;
  font-size: 12px;
  white-space: nowrap;
  flex: 0 0 auto;
}
.ann-attachment {
  margin-top: 8px;
}
.md-body {
  color: #334155;
  line-height: 1.65;
  font-size: 14px;
}
.md-body :deep(h1),
.md-body :deep(h2),
.md-body :deep(h3) {
  margin: 10px 0 6px;
  color: #0f172a;
}
.md-body :deep(p) {
  margin: 6px 0;
}
.md-body :deep(ul),
.md-body :deep(ol) {
  margin: 6px 0;
  padding-left: 20px;
}
.md-body :deep(code) {
  background: #e2e8f0;
  padding: 1px 5px;
  border-radius: 4px;
}
.md-body :deep(pre) {
  background: #0f172a;
  color: #e2e8f0;
  padding: 10px 12px;
  border-radius: 8px;
  overflow: auto;
}
.md-body :deep(pre code) {
  background: transparent;
  padding: 0;
}
</style>

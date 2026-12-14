<template>
  <el-container class="shell" :class="{ 'mobile-shell': isMobile, 'mobile-menu-open': mobileMenuOpen }">
    <div v-if="isMobile && mobileMenuOpen" class="mobile-mask" @click="mobileMenuOpen = false" />
    <el-aside width="244px" class="aside">
      <div class="brand">
        <span class="brand-mark"><el-icon :size="23"><Cpu /></el-icon></span>
        <div class="brand-copy">
          <div class="brand-title">{{ authState.platformName }}</div>
          <div class="brand-sub">{{ t("GPU 运维平台", "GPU Operations Platform") }}</div>
        </div>
        <button
          v-if="isMobile"
          type="button"
          class="mobile-drawer-close"
          :aria-label="t('关闭菜单', 'Close menu')"
          @click="mobileMenuOpen = false"
        >
          <el-icon :size="18"><Close /></el-icon>
        </button>
      </div>

      <el-menu :default-active="activePath" :default-openeds="defaultOpeneds" router class="menu" @select="onMenuSelect">
        <template v-if="authState.role === 'admin'">
          <el-sub-menu index="grp-overview">
            <template #title><el-icon><DataBoard /></el-icon><span>{{ t("总览", "Overview") }}</span></template>
            <el-menu-item index="/admin/board">{{ t("运营看板", "Dashboard") }}</el-menu-item>
            <el-menu-item index="/admin/status">{{ t("集群总览", "Cluster Overview") }}</el-menu-item>
            <el-menu-item index="/admin/racks">{{ t("机柜功率", "Rack Power") }}</el-menu-item>
          </el-sub-menu>
          <el-sub-menu index="grp-resource">
            <template #title><el-icon><Monitor /></el-icon><span>{{ t("资源与计费", "Resources & Billing") }}</span></template>
            <el-menu-item index="/admin/nodes">{{ t("节点管理", "Node Management") }}</el-menu-item>
            <el-menu-item index="/admin/usage">{{ t("进程审计", "Process Audit") }}</el-menu-item>
            <el-menu-item index="/admin/points">{{ t("积分管理", "Points") }}</el-menu-item>
          </el-sub-menu>
          <el-sub-menu index="grp-access">
            <template #title><el-icon><UserFilled /></el-icon><span>{{ t("账号与访问", "Accounts & Access") }}</span></template>
            <el-menu-item index="/admin/users">{{ t("平台用户", "Platform Users") }}</el-menu-item>
            <el-menu-item index="/admin/accounts">
              <el-badge :value="accountMappingTodoCount" :hidden="accountMappingTodoCount === 0">
                <span>{{ t("账号映射", "Account Mapping") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/admin/account-provision">
              <el-badge :value="accountProvisionTodoCount" :hidden="accountProvisionTodoCount === 0" type="danger">
                <span>{{ t("账号开通", "Account Provision") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/admin/requests">
              <el-badge :is-dot="reviewTodoCount > 0" type="danger">
                <span>{{ t("注册与资料审核", "Account Review") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/admin/power-users">{{ t("高级用户", "Power Users") }}</el-menu-item>
            <el-menu-item index="/admin/whitelist">{{ t("SSH名单", "SSH Lists") }}</el-menu-item>
          </el-sub-menu>
          <el-sub-menu index="grp-system">
            <template #title><el-icon><Setting /></el-icon><span>{{ t("系统与容灾", "System") }}</span></template>
            <el-menu-item index="/admin/setup">{{ t("系统设置", "System Setup") }}</el-menu-item>
            <el-menu-item index="/admin/ha">{{ t("容灾同步", "HA Sync") }}</el-menu-item>
            <el-menu-item index="/admin/announcements">{{ t("公告管理", "Announcements") }}</el-menu-item>
            <el-menu-item index="/admin/guideline">{{ t("用户准则", "Guidelines") }}</el-menu-item>
            <el-menu-item index="/admin/notebook">{{ t("管理员记事本", "Notebook") }}</el-menu-item>
            <el-menu-item index="/admin/mail">{{ t("邮件设置", "Mail Settings") }}</el-menu-item>
            <el-menu-item index="/admin/demo" class="demo-menu-item">
              <span>{{ t("界面演示", "Interface Demo") }}</span>
              <el-tag class="menu-demo-tag" size="small" effect="dark" type="warning">DEMO</el-tag>
            </el-menu-item>
          </el-sub-menu>
        </template>
        <template v-else-if="authState.role === 'power_user'">
          <el-sub-menu index="grp-power">
            <template #title><el-icon><DataBoard /></el-icon><span>{{ t("授权功能", "Authorized") }}</span></template>
            <el-menu-item v-if="authState.canViewBoard" index="/admin/board">{{ t("运营看板", "Dashboard") }}</el-menu-item>
            <el-menu-item v-if="authState.canViewNodes" index="/admin/nodes">{{ t("节点管理", "Node Management") }}</el-menu-item>
            <el-menu-item v-if="authState.canManagePoints || authState.canPointsUsers || authState.canPointsBatchFiltered || authState.canPointsBatchAll || authState.canPointsRecords || authState.canPointsMonthly || authState.canPointsSpecialRules" index="/admin/points">{{ t("积分管理", "Points") }}</el-menu-item>
            <el-menu-item v-if="authState.canManagePlatformUsers" index="/admin/users">{{ t("平台用户管理", "Platform Users") }}</el-menu-item>
            <el-menu-item v-if="authState.canReviewRequests" index="/admin/requests">
              <el-badge :is-dot="reviewTodoCount > 0" type="danger">
                <span>{{ t("注册与资料审核", "Account Review") }}</span>
              </el-badge>
            </el-menu-item>
          </el-sub-menu>
          <el-sub-menu index="grp-user">
            <template #title><el-icon><WalletFilled /></el-icon><span>{{ t("我的中心", "My Center") }}</span></template>
            <el-menu-item index="/user/balance">
              <el-badge :is-dot="userPointsUnreadCount > 0" type="danger">
                <span>{{ t("我的积分", "My Points") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/user/nodes">
              <el-badge :value="userGPURequestPendingCount" :hidden="userGPURequestPendingCount === 0" type="danger">
                <span>{{ t("我的节点", "My Nodes") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/user/usage">{{ t("我的用量", "My Usage") }}</el-menu-item>
            <el-menu-item index="/user/accounts">
              <el-badge :is-dot="userAccountProvisionHasNew" type="danger">
                <span>{{ t("节点账号", "Node Accounts") }}</span>
              </el-badge>
            </el-menu-item>
          </el-sub-menu>
        </template>
        <template v-else>
          <el-sub-menu index="grp-user">
            <template #title><el-icon><WalletFilled /></el-icon><span>{{ t("我的中心", "My Center") }}</span></template>
            <el-menu-item index="/user/balance">
              <el-badge :is-dot="userPointsUnreadCount > 0" type="danger">
                <span>{{ t("我的积分", "My Points") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/user/nodes">
              <el-badge :value="userGPURequestPendingCount" :hidden="userGPURequestPendingCount === 0" type="danger">
                <span>{{ t("我的节点", "My Nodes") }}</span>
              </el-badge>
            </el-menu-item>
            <el-menu-item index="/user/usage">{{ t("我的用量", "My Usage") }}</el-menu-item>
            <el-menu-item index="/user/accounts">
              <el-badge :is-dot="userAccountProvisionHasNew" type="danger">
                <span>{{ t("节点账号", "Node Accounts") }}</span>
              </el-badge>
            </el-menu-item>
          </el-sub-menu>
        </template>
      </el-menu>

      <div v-if="isMobile && authState.role === 'admin'" class="mobile-aside-footer">
        <button type="button" class="mobile-conn-toggle" @click="showControllerConfig = !showControllerConfig">
          <el-icon><Link /></el-icon>
          <span>{{ showControllerConfig ? t("收起连接设置", "Hide Connection Settings") : t("连接设置", "Connection Settings") }}</span>
        </button>
        <div v-if="showControllerConfig" class="mobile-conn-editor">
          <el-input
            v-model="settingsState.baseUrl"
            :placeholder="t('留空表示当前站点', 'Leave empty to use current site')"
            size="small"
            clearable
            @change="persist"
          />
          <el-button type="primary" size="small" @click="persist">
            {{ t("保存", "Save") }}
          </el-button>
        </div>
      </div>
    </el-aside>

    <el-container class="content-shell">
      <el-header class="header" :class="{ 'mobile-header': isMobile }">
        <template v-if="isMobile">
          <div class="mobile-bar-left">
            <button
              type="button"
              class="mobile-icon-btn"
              :aria-label="t('菜单', 'Menu')"
              @click="toggleMobileMenu"
            >
              <el-icon :size="20"><Menu /></el-icon>
            </button>
            <div class="mobile-page-title">{{ currentPageTitle }}</div>
          </div>
          <div class="mobile-bar-right">
            <button
              type="button"
              class="mobile-icon-btn"
              :aria-label="t('公告与用户准则', 'Notices & Guidelines')"
              @click="openNoticeDrawer('announcements')"
            >
              <el-badge :is-dot="userNoticeHasNew" type="danger">
                <el-icon :size="18"><Bell /></el-icon>
              </el-badge>
            </button>
            <button
              type="button"
              class="mobile-icon-btn"
              :aria-label="t('搜索功能', 'Search features')"
              @click="openMobileSearch"
            >
              <el-icon :size="18"><Search /></el-icon>
            </button>
            <button type="button" class="mobile-lang-btn" @click="toggleUiLanguage">
              {{ uiLocaleState.language === "en" ? "中" : "EN" }}
            </button>
            <el-dropdown trigger="click" @command="onUserCommand">
              <button type="button" class="mobile-avatar-btn" :aria-label="authState.username">
                <span class="user-avatar">{{ userInitial }}</span>
              </button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item disabled>
                    <span class="mobile-dropdown-user">{{ authState.username }} · {{ accountRoleLabel }}</span>
                  </el-dropdown-item>
                  <el-dropdown-item divided command="profile"><el-icon><User /></el-icon>{{ t("个人资料", "Profile") }}</el-dropdown-item>
                  <el-dropdown-item command="password"><el-icon><Key /></el-icon>{{ t("修改密码", "Change Password") }}</el-dropdown-item>
                  <el-dropdown-item divided command="logout"><el-icon><SwitchButton /></el-icon>{{ t("退出登录", "Logout") }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </div>
        </template>
        <template v-else>
          <div class="header-left">
            <template v-if="authState.role === 'admin'">
              <el-button text class="controller-toggle" @click="showControllerConfig = !showControllerConfig">
                <el-icon><Link /></el-icon>
                <span>{{ showControllerConfig ? t("收起连接设置", "Hide Connection Settings") : t("连接设置", "Connection Settings") }}</span>
              </el-button>
              <div v-if="showControllerConfig" class="controller-editor">
                <span class="muted">{{ t("控制器地址", "Controller URL") }}</span>
                <el-input
                  v-model="settingsState.baseUrl"
                  :placeholder="t('留空表示当前站点', 'Leave empty to use current site')"
                  style="max-width: 320px"
                  @change="persist"
                  clearable
                />
                <el-button @click="persist" type="primary" size="small">
                  <el-icon><Check /></el-icon>
                  {{ t("保存", "Save") }}
                </el-button>
              </div>
            </template>
          </div>
          <div class="header-search">
            <el-autocomplete
              ref="featureSearchRef"
              v-model="featureSearchText"
              :fetch-suggestions="queryFeatureSearch"
              :trigger-on-focus="true"
              clearable
              fit-input-width
              popper-class="feature-search-popper"
              :placeholder="t('搜索功能 / 设置', 'Search features / settings')"
              @select="openSearchEntry"
            >
              <template #prefix><el-icon><Search /></el-icon></template>
              <template #suffix><kbd>{{ shortcutLabel }}</kbd></template>
              <template #default="{ item }">
                <div class="feature-search-option">
                  <div><strong>{{ item.title }}</strong><span>{{ item.group }}</span></div>
                  <small>{{ item.description }}</small>
                </div>
              </template>
            </el-autocomplete>
          </div>
          <div class="header-right">
            <button
              type="button"
              class="notice-trigger"
              :aria-label="t('公告与用户准则', 'Notices & Guidelines')"
              @click="openNoticeDrawer('announcements')"
            >
              <el-badge :is-dot="userNoticeHasNew" type="danger" class="notice-badge">
                <el-icon :size="16"><Bell /></el-icon>
              </el-badge>
              <span>{{ t("公告", "Notices") }}</span>
            </button>
            <el-button text @click="toggleUiLanguage">{{ uiLocaleState.language === "en" ? "中" : "EN" }}</el-button>
            <el-dropdown trigger="click" @command="onUserCommand">
              <button type="button" class="user-menu-trigger">
                <span class="user-avatar">{{ userInitial }}</span>
                <span class="user-meta">
                  <strong>{{ authState.username }}</strong>
                  <small>{{ accountRoleLabel }}</small>
                </span>
                <el-icon><ArrowDown /></el-icon>
              </button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="profile"><el-icon><User /></el-icon>{{ t("个人资料", "Profile") }}</el-dropdown-item>
                  <el-dropdown-item command="password"><el-icon><Key /></el-icon>{{ t("修改密码", "Change Password") }}</el-dropdown-item>
                  <el-dropdown-item divided command="logout"><el-icon><SwitchButton /></el-icon>{{ t("退出登录", "Logout") }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </div>
        </template>
      </el-header>

      <div v-if="isMobile && mobileSearchOpen" class="mobile-search-sheet" @click.self="closeMobileSearch">
        <div class="mobile-search-panel">
          <div class="mobile-search-bar">
            <el-input
              ref="mobileSearchInputRef"
              v-model="featureSearchText"
              clearable
              :placeholder="t('搜索功能 / 设置', 'Search features / settings')"
            >
              <template #prefix><el-icon><Search /></el-icon></template>
            </el-input>
            <button type="button" class="mobile-search-cancel" @click="closeMobileSearch">
              {{ t("取消", "Cancel") }}
            </button>
          </div>
          <div class="mobile-search-list">
            <button
              v-for="item in mobileSearchResults"
              :key="`${item.path}-${item.title}`"
              type="button"
              class="mobile-search-item"
              @click="openSearchEntry(item)"
            >
              <div class="mobile-search-item-head">
                <strong>{{ item.title }}</strong>
                <span>{{ item.group }}</span>
              </div>
              <small>{{ item.description }}</small>
            </button>
            <div v-if="mobileSearchResults.length === 0" class="mobile-search-empty">
              {{ t("未找到匹配的功能", "No matching features") }}
            </div>
          </div>
        </div>
      </div>

      <el-main class="main" :class="{ 'mobile-main': isMobile }">
        <el-alert
          v-if="showApiBaseWarning"
          :title="t(`当前页面 API 实际连接到：${effectiveApiBase}`, `Current API base: ${effectiveApiBase}`)"
          type="warning"
          show-icon
          :closable="false"
          style="margin-bottom: 12px"
        />
        <router-view :key="activePath" />
      </el-main>

      <nav v-if="isMobile" class="mobile-tabbar" :aria-label="t('底部导航', 'Bottom Navigation')">
        <button
          v-for="tab in mobileBottomTabs"
          :key="tab.key"
          type="button"
          class="mobile-tab-item"
          :class="{ active: tab.path ? activePath === tab.path : mobileMenuOpen }"
          @click="onMobileTabClick(tab)"
        >
          <span class="mobile-tab-icon">
            <el-icon :size="20"><component :is="tab.icon" /></el-icon>
            <i v-if="tab.dot" class="mobile-tab-dot" />
            <em v-else-if="tab.badge && tab.badge > 0" class="mobile-tab-badge">{{ tab.badge > 99 ? "99+" : tab.badge }}</em>
          </span>
          <span class="mobile-tab-label">{{ tab.label }}</span>
        </button>
      </nav>
      <NoticeDrawer v-model="noticeDrawerOpen" :initial-tab="noticeDrawerTab" />
    </el-container>
  </el-container>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { persistSettings, settingsState } from "../lib/settingsStore";
import { authState, logout } from "../lib/authStore";
import { ElMessage } from "element-plus";
import { ApiClient } from "../lib/api";
import { toServerEpochMs } from "../lib/time";
import { pickText, toggleUiLanguage, uiLocaleState } from "../lib/uiLocale";
import { deviceState } from "../lib/device";
import NoticeDrawer from "../components/NoticeDrawer.vue";
import {
  ArrowDown,
  Bell,
  Check,
  Checked,
  Close,
  Coin,
  Cpu,
  DataBoard,
  DataLine,
  Key,
  Link,
  Menu,
  Monitor,
  Odometer,
  Search,
  SwitchButton,
  Setting,
  User,
  UserFilled,
  WalletFilled,
} from "@element-plus/icons-vue";

const route = useRoute();
const router = useRouter();
const activePath = computed(() => route.path);
const defaultOpeneds = computed(() => {
  if (authState.role === "admin") {
    return ["grp-overview", "grp-resource", "grp-access", "grp-system"];
  }
  if (authState.role === "power_user") return ["grp-power", "grp-user"];
  return ["grp-user"];
});
const reviewTodoCount = ref(0);
const accountOpenTodoCount = ref(0);
const accountUnbindTodoCount = ref(0);
const accountMappingTodoCount = computed(() => Number(accountUnbindTodoCount.value || 0));
const accountProvisionTodoCount = computed(() => Number(accountOpenTodoCount.value || 0));
const effectiveApiBase = computed(() => settingsState.baseUrl?.trim() || window.location.origin);
const showApiBaseWarning = computed(() => {
  const saved = settingsState.baseUrl?.trim() || "";
  const origin = window.location.origin;
  return !!saved && saved !== origin;
});
const showControllerConfig = ref(false);
const noticeDrawerOpen = ref(false);
const noticeDrawerTab = ref<"announcements" | "guideline">("announcements");
let lastAutoOpenedAnnouncementTs = "";
const userNoticeHasNew = ref(false);
const userPointsUnreadCount = ref(0);
const userAccountProvisionHasNew = ref(false);
const userGPURequestPendingCount = ref(0);
const isMobile = computed(() => deviceState.isMobile);
const mobileMenuOpen = ref(false);
const mobileSearchOpen = ref(false);
const mobileSearchInputRef = ref<any>(null);
let reviewTodoTimer: ReturnType<typeof setInterval> | null = null;
let userNoticeTimer: ReturnType<typeof setInterval> | null = null;
let userPointsTimer: ReturnType<typeof setInterval> | null = null;
let userAccountProvisionTimer: ReturnType<typeof setInterval> | null = null;
const navPollIntervalMs = computed(() => (deviceState.isMobileUA ? 120 * 1000 : 60 * 1000));
const NAV_POLL_COOLDOWN_MS = 15 * 1000;
let lastReviewPollAt = 0;
let lastNoticePollAt = 0;
let lastPointsPollAt = 0;
let lastProvisionPollAt = 0;

type MobileBottomTab = {
  key: string;
  label: string;
  path?: string;
  icon: any;
  dot?: boolean;
  badge?: number;
};

const currentPageTitle = computed(() => {
  const path = route.path;
  const map: Record<string, [string, string]> = {
    "/admin/board": ["运营看板", "Dashboard"],
    "/admin/status": ["集群总览", "Cluster Overview"],
    "/admin/racks": ["机柜功率", "Rack Power"],
    "/admin/nodes": ["节点管理", "Node Management"],
    "/admin/usage": ["进程审计", "Process Audit"],
    "/admin/points": ["积分管理", "Points"],
    "/admin/users": ["平台用户", "Platform Users"],
    "/admin/accounts": ["账号映射", "Account Mapping"],
    "/admin/account-provision": ["账号开通", "Account Provision"],
    "/admin/requests": ["审核中心", "Account Review"],
    "/admin/power-users": ["高级用户", "Power Users"],
    "/admin/whitelist": ["SSH 名单", "SSH Lists"],
    "/admin/setup": ["系统设置", "System Setup"],
    "/admin/ha": ["容灾同步", "HA Sync"],
    "/admin/announcements": ["公告管理", "Announcements"],
    "/admin/guideline": ["用户准则", "Guidelines"],
    "/admin/notebook": ["记事本", "Notebook"],
    "/admin/mail": ["邮件设置", "Mail Settings"],
    "/admin/demo": ["界面演示", "Interface Demo"],
    "/admin/profile": ["管理员资料", "Admin Profile"],
    "/user/notices": ["公告与准则", "Notices"],
    "/user/balance": ["我的积分", "My Points"],
    "/user/usage": ["我的用量", "My Usage"],
    "/user/accounts": ["节点账号", "Node Accounts"],
    "/user/profile": ["个人资料", "Profile"],
    "/user/change-password": ["修改密码", "Change Password"],
  };
  const pair = map[path];
  return pair ? t(pair[0], pair[1]) : authState.platformName;
});

const mobileBottomTabs = computed<MobileBottomTab[]>(() => {
  if (authState.role === "admin") {
    return [
      { key: "points", label: t("积分", "Points"), path: "/admin/points", icon: Coin },
      { key: "requests", label: t("审核", "Review"), path: "/admin/requests", icon: Checked, badge: reviewTodoCount.value },
      { key: "status", label: t("集群", "Cluster"), path: "/admin/status", icon: Odometer },
      { key: "nodes", label: t("节点", "Nodes"), path: "/admin/nodes", icon: Monitor },
      { key: "more", label: t("更多", "More"), icon: Menu, dot: accountProvisionTodoCount.value > 0 || accountMappingTodoCount.value > 0 },
    ];
  }
  if (authState.role === "power_user") {
    const tabs: MobileBottomTab[] = [];
    const canPoints = !!(
      authState.canManagePoints ||
      authState.canPointsUsers ||
      authState.canPointsBatchFiltered ||
      authState.canPointsBatchAll ||
      authState.canPointsRecords ||
      authState.canPointsMonthly ||
      authState.canPointsSpecialRules
    );
    if (canPoints) tabs.push({ key: "admin-points", label: t("积分管理", "Points"), path: "/admin/points", icon: Coin });
    if (authState.canReviewRequests && tabs.length < 3) {
      tabs.push({ key: "requests", label: t("审核", "Review"), path: "/admin/requests", icon: Checked, badge: reviewTodoCount.value });
    }
    if (authState.canViewNodes && tabs.length < 3) tabs.push({ key: "nodes", label: t("节点", "Nodes"), path: "/admin/nodes", icon: Monitor });
    if (tabs.length < 4) tabs.push({ key: "balance", label: t("积分", "My Points"), path: "/user/balance", icon: WalletFilled, dot: userPointsUnreadCount.value > 0 });
    if (tabs.length < 4) tabs.push({ key: "accounts", label: t("账号", "Accounts"), path: "/user/accounts", icon: UserFilled, dot: userAccountProvisionHasNew.value });
    tabs.push({ key: "more", label: t("更多", "More"), icon: Menu });
    return tabs.slice(0, 5);
  }
  return [
    { key: "balance", label: t("积分", "Points"), path: "/user/balance", icon: WalletFilled, dot: userPointsUnreadCount.value > 0 },
    { key: "nodes", label: t("节点", "Nodes"), path: "/user/nodes", icon: Monitor, badge: userGPURequestPendingCount.value },
    { key: "usage", label: t("用量", "Usage"), path: "/user/usage", icon: DataLine },
    { key: "accounts", label: t("账号", "Accounts"), path: "/user/accounts", icon: UserFilled, dot: userAccountProvisionHasNew.value },
  ];
});

function onMobileTabClick(tab: MobileBottomTab) {
  if (!tab.path) {
    mobileMenuOpen.value = !mobileMenuOpen.value;
    return;
  }
  mobileMenuOpen.value = false;
  if (route.path !== tab.path) {
    void router.push(tab.path);
  }
}

function openMobileSearch() {
  mobileMenuOpen.value = false;
  mobileSearchOpen.value = true;
  void nextTick(() => {
    mobileSearchInputRef.value?.focus?.();
  });
}

function closeMobileSearch() {
  mobileSearchOpen.value = false;
  featureSearchText.value = "";
}
const accountRoleLabel = computed(() => authState.role === "admin"
  ? t("管理员", "Admin")
  : authState.role === "power_user"
    ? t("高级用户", "Power User")
    : t("用户", "User"));
const userInitial = computed(() => String(authState.username || "U").trim().slice(0, 1).toUpperCase());
type FeatureSearchEntry = {
  value: string;
  title: string;
  group: string;
  description: string;
  path: string;
  keywords: string;
};

const featureSearchRef = ref<any>(null);
const featureSearchText = ref("");
const shortcutLabel = computed(() => /Mac|iPhone|iPad/i.test(navigator.platform) ? "⌘K" : "Ctrl K");

function searchEntry(title: string, group: string, path: string, description: string, keywords = ""): FeatureSearchEntry {
  return { value: `${title} · ${group}`, title, group, path, description, keywords };
}

const userSearchEntries = computed<FeatureSearchEntry[]>(() => [
  searchEntry(t("我的积分", "My Points"), t("我的中心", "My Center"), "/user/balance", t("查看通用、结转、专属积分、申请积分和变动记录", "Review points balances, request points, and view transaction history"), "积分余额 充值 结转 专属 申请积分 jf points balance"),
  searchEntry(t("我的节点", "My Nodes"), t("我的中心", "My Center"), "/user/nodes", t("查看已绑定节点的 GPU 实时状态、发布用卡声明与同节点约卡", "View live GPU status on your bound nodes, post usage notices, and coordinate with peers"), "节点 gpu 显卡 空闲 占卡 约卡 nodes"),
  searchEntry(t("我的用量", "My Usage"), t("我的中心", "My Center"), "/user/usage", t("查询个人 CPU、GPU 使用与积分消耗", "Review your CPU/GPU usage and points consumed"), "使用记录 进程 cpu gpu yl usage"),
  searchEntry(t("节点账号", "Node Accounts"), t("我的中心", "My Center"), "/user/accounts", t("查看节点账号、申请开通和解密密钥", "Review node accounts, request provisioning, and decrypt SSH keys"), "ssh 开通 密钥 解密 账号 jd key"),
  searchEntry(t("公告与用户准则", "Notices & Guidelines"), t("我的中心", "My Center"), "/user/notices", t("查看平台公告、维护信息和使用规范", "Read platform notices, maintenance updates, and usage guidelines"), "通知 公告 准则 notice guideline"),
  searchEntry(t("个人资料", "Profile"), t("账号安全", "Account Security"), "/user/profile", t("查看和修改个人身份资料", "Review and update your profile"), "姓名 邮箱 学号 导师 profile grzl"),
  searchEntry(t("修改密码", "Change Password"), t("账号安全", "Account Security"), "/user/change-password", t("修改当前登录密码", "Change your current password"), "密码 安全 password mm"),
]);

const adminSearchEntries: FeatureSearchEntry[] = [
  searchEntry("运营看板", "总览", "/admin/board", "查看资源使用、积分消耗和用户概览", "dashboard 看板 统计 yy kb"),
  searchEntry("数据留存与清理", "进程审计 · 数据工具", "/admin/usage", "设置滚动保留天数，导出或删除进程采样", "保留天数 自动删除 清理 retention delete sjlc"),
  searchEntry("用量数据导出", "运营看板", "/admin/board", "按统计区间导出 CSV", "csv export 导出 运营"),
  searchEntry("集群状态", "总览", "/admin/status", "查看节点 CPU 与每张 GPU 的实时状态", "监控 显卡 温度 显存 在线 gpu cpu jc jq"),
  searchEntry("机柜功率", "总览", "/admin/racks", "管理机柜槽位、核算功率并查看 GPU 实时功耗", "机柜 功率 容量 槽位 rack power jg gl"),
  searchEntry("节点管理", "资源与计费", "/admin/nodes", "管理节点策略、版本和运行状态", "节点 同步 agent jd node"),
  searchEntry("节点限速策略", "节点管理", "/admin/nodes", "配置低积分和欠费 CPU 限速", "cpu quota throttle 限制 xscl"),
  searchEntry("节点磁盘配额", "节点管理", "/admin/nodes", "配置用户磁盘软硬配额", "disk quota home mnt 硬盘 pe"),
  searchEntry("节点计费参数", "节点管理", "/admin/nodes", "配置 GPU 与 CPU 单价", "价格 单价 billing price jf cs"),
  searchEntry("GPU 可见与独享", "节点管理", "/admin/nodes", "配置用户可见 GPU 和节点独享规则", "显卡 可见 独占 exclusive visibility gpu"),
  searchEntry("节点安全事件", "节点管理", "/admin/nodes", "查看端口扫描、挖矿和可疑进程", "安全 恶意 扫描 挖矿 security aq"),
  searchEntry("进程审计", "资源与计费", "/admin/usage", "查询用户与节点进程使用记录", "进程 记录 usage audit csv jc"),
  searchEntry("积分管理", "资源与计费", "/admin/points", "查看余额并调整用户积分", "加分 扣分 余额 points jf"),
  searchEntry("积分月度规则", "积分管理", "/admin/points", "配置每月积分、结转和欠费上限", "博士 硕士 月初 结转 monthly rule"),
  searchEntry("积分特殊规则", "积分管理", "/admin/points", "配置单个用户的特殊积分规则", "special rule 特殊 用户 jf"),
  searchEntry("平台用户", "账号与访问", "/admin/users", "管理平台账号、状态和资料", "用户 删除 恢复 黑名单 csv yh"),
  searchEntry("账号映射", "账号与访问", "/admin/accounts", "维护平台账号与节点账号绑定", "绑定 解绑 mapping bind zh"),
  searchEntry("绑定安全策略", "账号映射", "/admin/accounts", "配置绑定挑战、冷却和试用资源限制", "challenge cooldown trial 风险 安全"),
  searchEntry("账号开通", "账号与访问", "/admin/account-provision", "开通节点账号并下发 SSH 密钥", "ssh 密钥 邮件 provision kt"),
  searchEntry("开通历史", "账号开通", "/admin/account-provision", "查看节点账号开通与邮件发送记录", "history 日志 记录 ktls"),
  searchEntry("注册与资料审核", "账号与访问", "/admin/requests", "审核注册、资料修改、开通和解绑申请", "注册 审核 申请 review zc sh"),
  searchEntry("高级用户权限", "账号与访问", "/admin/power-users", "管理高级用户的功能授权", "授权 权限 power user gjyh"),
  searchEntry("SSH 名单", "账号与访问", "/admin/whitelist", "管理黑名单、白名单、豁免和临时账号", "blacklist whitelist exemption temporary ssh hbm"),
  searchEntry("容灾同步", "系统与容灾", "/admin/ha", "配置主备控制器与同步周期", "ha dr backup 灾备 同步 rz"),
  searchEntry("公告管理", "系统与容灾", "/admin/announcements", "发布和维护平台公告", "通知 announcement gg"),
  searchEntry("用户准则", "系统与容灾", "/admin/guideline", "编辑注册和资源使用规范", "规则 guideline zhunze yz"),
  searchEntry("管理员记事本", "系统与容灾", "/admin/notebook", "记录内部运维事项", "note notebook 记录 jsb"),
  searchEntry("邮件设置", "系统与容灾", "/admin/mail", "配置 SMTP 与通知邮件", "smtp mail 邮箱 发信 yj"),
  searchEntry("界面演示", "系统与容灾", "/admin/demo", "使用 Mock 数据预览不同身份页面", "demo mock 预览 身份 ys"),
  searchEntry("管理员资料", "账号安全", "/admin/profile", "查看管理员资料和安全状态", "profile 2fa grzl"),
];

const searchableEntries = computed(() => {
  const localizedUsers = userSearchEntries.value;
  if (authState.role === "admin") return [...adminSearchEntries, ...localizedUsers.filter((item) => item.path.endsWith("change-password"))];
  if (authState.role !== "power_user") return localizedUsers;
  const authorized: FeatureSearchEntry[] = [];
  if (authState.canViewBoard) authorized.push(...adminSearchEntries.filter((item) => item.path === "/admin/board"));
  if (authState.canViewNodes) authorized.push(...adminSearchEntries.filter((item) => item.path === "/admin/nodes"));
  if (authState.canManagePoints || authState.canPointsUsers || authState.canPointsBatchFiltered || authState.canPointsBatchAll || authState.canPointsRecords || authState.canPointsMonthly || authState.canPointsSpecialRules) authorized.push(...adminSearchEntries.filter((item) => item.path === "/admin/points"));
  if (authState.canManagePlatformUsers) authorized.push(...adminSearchEntries.filter((item) => item.path === "/admin/users"));
  if (authState.canReviewRequests) authorized.push(...adminSearchEntries.filter((item) => item.path === "/admin/requests"));
  return [...authorized, ...localizedUsers];
});

function t(zh: string, en: string): string {
  return pickText(zh, en);
}

function normalizeSearchText(value: string): string {
  return String(value || "")
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[\s·/_:：()（）\-]+/g, "")
    .replace(/[^\p{L}\p{N}]/gu, "");
}

function editDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let previous = Array.from({ length: b.length + 1 }, (_, index) => index);
  for (let i = 1; i <= a.length; i += 1) {
    const current = [i];
    for (let j = 1; j <= b.length; j += 1) {
      current[j] = Math.min(
        current[j - 1] + 1,
        previous[j] + 1,
        previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    previous = current;
  }
  return previous[b.length];
}

function subsequenceRatio(needle: string, haystack: string): number {
  if (!needle || !haystack) return 0;
  let matched = 0;
  for (const char of haystack) {
    if (char === needle[matched]) matched += 1;
    if (matched === needle.length) return matched / haystack.length;
  }
  return 0;
}

function fuzzyTermScore(term: string, candidates: string[]): number {
  let best = -1;
  for (const candidate of candidates) {
    if (!candidate) continue;
    if (candidate === term) best = Math.max(best, 120);
    else if (candidate.startsWith(term)) best = Math.max(best, 104 - Math.min(18, candidate.length - term.length));
    else {
      const index = candidate.indexOf(term);
      if (index >= 0) best = Math.max(best, 88 - Math.min(24, index));
    }
    if (term.length >= 2 && Math.abs(candidate.length - term.length) <= 3) {
      const distance = editDistance(term, candidate);
      const allowed = Math.max(1, Math.floor(Math.max(term.length, candidate.length) * .34));
      if (distance <= allowed) best = Math.max(best, 72 - distance * 12);
    }
    const sequence = subsequenceRatio(term, candidate);
    if (sequence > 0) best = Math.max(best, 42 + Math.round(sequence * 22));
  }
  return best;
}

function featureSearchScore(query: string, item: FeatureSearchEntry): number {
  const rawTerms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const terms = rawTerms.map(normalizeSearchText).filter(Boolean);
  if (!terms.length) return 1;
  const title = normalizeSearchText(item.title);
  const group = normalizeSearchText(item.group);
  const description = normalizeSearchText(item.description);
  const keywordParts = item.keywords.split(/\s+/).map(normalizeSearchText).filter(Boolean);
  const whole = normalizeSearchText(`${item.title}${item.group}${item.description}${item.keywords}`);
  let score = 0;
  for (const term of terms) {
    const partScore = fuzzyTermScore(term, [title, group, description, whole, ...keywordParts]);
    if (partScore < 0) return -1;
    score += partScore;
    if (title.includes(term)) score += 28;
    if (group.includes(term)) score += 10;
  }
  return score;
}

function queryFeatureSearch(query: string, callback: (items: FeatureSearchEntry[]) => void) {
  const value = query.trim();
  if (!value) {
    callback(searchableEntries.value.slice(0, 10));
    return;
  }
  const results = searchableEntries.value
    .map((item, index) => ({ item, index, score: featureSearchScore(value, item) }))
    .filter((row) => row.score >= 0)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, 12)
    .map((row) => row.item);
  callback(results);
}

const mobileSearchResults = computed<FeatureSearchEntry[]>(() => {
  const value = featureSearchText.value.trim();
  if (!value) return searchableEntries.value.slice(0, 12);
  return searchableEntries.value
    .map((item, index) => ({ item, index, score: featureSearchScore(value, item) }))
    .filter((row) => row.score >= 0)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, 14)
    .map((row) => row.item);
});

function openNoticeDrawer(tab: "announcements" | "guideline" = "announcements") {
  noticeDrawerTab.value = tab;
  noticeDrawerOpen.value = true;
}

function onOpenNoticeDrawerEvent(event: Event) {
  const detail = (event as CustomEvent)?.detail;
  const tab = detail?.tab === "guideline" ? "guideline" : "announcements";
  openNoticeDrawer(tab);
}

async function openSearchEntry(item: FeatureSearchEntry) {
  featureSearchText.value = "";
  mobileSearchOpen.value = false;
  if (item.path === "/user/notices") {
    openNoticeDrawer("announcements");
    if (isMobile.value) mobileMenuOpen.value = false;
    return;
  }
  if (route.path !== item.path) await router.push(item.path);
  if (isMobile.value) mobileMenuOpen.value = false;
}

function onFeatureSearchShortcut(event: KeyboardEvent) {
  if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "k") return;
  event.preventDefault();
  featureSearchRef.value?.focus?.();
}

function persist() {
  persistSettings();
  ElMessage.success(t("保存成功", "Saved"));
}

async function doLogout() {
  await logout();
  await router.push("/login");
}

async function onUserCommand(command: string) {
  if (command === "logout") {
    await doLogout();
    return;
  }
  if (command === "profile") {
    await router.push(authState.role === "admin" ? "/admin/profile" : "/user/profile");
    return;
  }
  if (command === "password") {
    await router.push("/user/change-password");
  }
}

function toggleMobileMenu() {
  if (!isMobile.value) return;
  mobileMenuOpen.value = !mobileMenuOpen.value;
}

function onMenuSelect() {
  if (isMobile.value) {
    mobileMenuOpen.value = false;
  }
}

function clearReviewTodoTimer() {
  if (reviewTodoTimer) {
    clearInterval(reviewTodoTimer);
    reviewTodoTimer = null;
  }
}

function clearUserNoticeTimer() {
  if (userNoticeTimer) {
    clearInterval(userNoticeTimer);
    userNoticeTimer = null;
  }
}

function clearUserPointsTimer() {
  if (userPointsTimer) {
    clearInterval(userPointsTimer);
    userPointsTimer = null;
  }
}

function clearUserAccountProvisionTimer() {
  if (userAccountProvisionTimer) {
    clearInterval(userAccountProvisionTimer);
    userAccountProvisionTimer = null;
  }
}

function canLoadReviewTodo(): boolean {
  if (!authState.authenticated) return false;
  if (authState.role === "admin") return true;
  return authState.role === "power_user" && !!(authState.canReviewRequests || authState.canManagePoints || authState.canPointsUsers);
}

function canLoadAccountOpenTodo(): boolean {
  return !!authState.authenticated && authState.role === "admin";
}

function canLoadUserNotice(): boolean {
  return !!authState.authenticated;
}

function canLoadUserPoints(): boolean {
  return !!authState.authenticated && (authState.role === "user" || authState.role === "power_user");
}

function canLoadUserAccountProvision(): boolean {
  return !!authState.authenticated && (authState.role === "user" || authState.role === "power_user");
}

function isDocumentVisible(): boolean {
  if (typeof document === "undefined") return true;
  return !document.hidden;
}

function userAnnouncementSeenKey(): string {
  const u = String(authState.username || "").trim() || "anonymous";
  return `gpuops_seen_announcement_ts_${u}`;
}

function userPointsSeenKey(): string {
  const u = String(authState.username || "").trim() || "anonymous";
  return `gpuops_seen_points_recharge_id_${u}`;
}

async function loadReviewTodoCount() {
  if (!canLoadReviewTodo()) {
    reviewTodoCount.value = 0;
    if (!canLoadAccountOpenTodo()) {
      accountOpenTodoCount.value = 0;
      accountUnbindTodoCount.value = 0;
    }
    return;
  }
  try {
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    try {
      const summary = await client.adminNavigationSummary();
      reviewTodoCount.value = Math.max(0, Number(summary.review_pending || 0)) + Math.max(0, Number(summary.points_request_pending || 0));
      accountOpenTodoCount.value = canLoadAccountOpenTodo() ? Math.max(0, Number(summary.open_pending || 0)) : 0;
      accountUnbindTodoCount.value = canLoadAccountOpenTodo() ? Math.max(0, Number(summary.unbind_pending || 0)) : 0;
      return;
    } catch (e: any) {
      if (e?.status !== 404) throw e;
    }

    const [registration, profile, accountRequests] = await Promise.all([
      client.adminRegistrationRequestsOverview({ limit: 2000 }),
      client.adminProfileChangeRequests({ status: "pending", limit: 2000 }),
      canLoadAccountOpenTodo() ? client.adminRequests({ status: "pending", limit: 5000 }) : Promise.resolve({ requests: [] }),
    ]);
    reviewTodoCount.value = Number((registration.pending ?? []).length + (registration.conflicts ?? []).length + (profile.requests ?? []).length);
    accountOpenTodoCount.value = Number((accountRequests.requests ?? []).filter((row) => String(row.request_type || "").trim() === "open").length);
    accountUnbindTodoCount.value = Number((accountRequests.requests ?? []).filter((row) => String(row.request_type || "").trim() === "unbind").length);
  } catch (e: any) {
    if (e?.status === 404 || e?.status === 403 || e?.status === 401) {
      reviewTodoCount.value = 0;
      accountOpenTodoCount.value = 0;
      accountUnbindTodoCount.value = 0;
      return;
    }
  }
}

function resetReviewTodoPolling(force = false) {
  clearReviewTodoTimer();
  if (route.path.startsWith("/admin/demo")) return;
  if (!isDocumentVisible()) return;
  const now = Date.now();
  if (force || now - lastReviewPollAt >= NAV_POLL_COOLDOWN_MS) {
    lastReviewPollAt = now;
    loadReviewTodoCount();
  }
  if (!canLoadReviewTodo()) return;
  reviewTodoTimer = setInterval(() => {
    if (!isDocumentVisible()) return;
    lastReviewPollAt = Date.now();
    loadReviewTodoCount();
  }, navPollIntervalMs.value);
}

async function loadUserNoticeState() {
  if (!canLoadUserNotice()) {
    userNoticeHasNew.value = false;
    return;
  }
  try {
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    const r = await client.announcements(1);
    const latest = String(r.announcements?.[0]?.created_at || "").trim();
    if (!latest) {
      userNoticeHasNew.value = false;
      return;
    }
    const seen = String(localStorage.getItem(userAnnouncementSeenKey()) || "").trim();
    let hasNew = false;
    if (!seen) {
      hasNew = true;
    } else {
      const latestTs = toServerEpochMs(latest);
      const seenTs = toServerEpochMs(seen);
      hasNew = Number.isNaN(latestTs) || Number.isNaN(seenTs) ? latest !== seen : latestTs > seenTs;
    }
    userNoticeHasNew.value = hasNew;
    if (
      hasNew &&
      latest !== lastAutoOpenedAnnouncementTs &&
      !noticeDrawerOpen.value &&
      !route.path.startsWith("/admin/demo") &&
      !route.path.startsWith("/admin/setup") &&
      route.path !== "/user/notices"
    ) {
      lastAutoOpenedAnnouncementTs = latest;
      openNoticeDrawer("announcements");
    }
  } catch {
    // ignore
  }
}

function resetUserNoticePolling(force = false) {
  clearUserNoticeTimer();
  if (route.path.startsWith("/admin/demo")) return;
  if (!isDocumentVisible()) return;
  const now = Date.now();
  if (force || now - lastNoticePollAt >= NAV_POLL_COOLDOWN_MS) {
    lastNoticePollAt = now;
    loadUserNoticeState();
  }
  if (!canLoadUserNotice()) return;
  userNoticeTimer = setInterval(() => {
    if (!isDocumentVisible()) return;
    lastNoticePollAt = Date.now();
    loadUserNoticeState();
  }, navPollIntervalMs.value);
}

async function loadUserPointsState() {
  if (!canLoadUserPoints()) {
    userPointsUnreadCount.value = 0;
    return;
  }
  try {
    const raw = String(localStorage.getItem(userPointsSeenKey()) || "").trim();
    const seenID = Number(raw);
    const sinceID = Number.isFinite(seenID) && seenID > 0 ? Math.floor(seenID) : 0;
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    const r = await client.userMyPointsIncrements({ sinceId: sinceID, limit: 200 });
    const unread = Number(r.unread_count || 0);
    userPointsUnreadCount.value = Number.isFinite(unread) ? Math.max(0, Math.floor(unread)) : 0;
  } catch (e: any) {
    if (e?.status === 404 || e?.status === 403 || e?.status === 401) {
      userPointsUnreadCount.value = 0;
      return;
    }
    userPointsUnreadCount.value = 0;
  }
}

function resetUserPointsPolling(force = false) {
  clearUserPointsTimer();
  if (route.path.startsWith("/admin/demo")) return;
  if (!isDocumentVisible()) return;
  const now = Date.now();
  if (force || now - lastPointsPollAt >= NAV_POLL_COOLDOWN_MS) {
    lastPointsPollAt = now;
    loadUserPointsState();
  }
  if (!canLoadUserPoints()) return;
  userPointsTimer = setInterval(() => {
    if (!isDocumentVisible()) return;
    lastPointsPollAt = Date.now();
    loadUserPointsState();
  }, navPollIntervalMs.value);
}

function isProvisionMessageDestroyedLike(row: any): boolean {
  if (!row) return true;
  if (String(row.destroyed_at || "").trim()) return true;
  if (!String(row.encrypted_payload || "").trim()) return true;
  const destroyAfterText = String(row.destroy_after_at || "").trim();
  if (!destroyAfterText) return false;
  const destroyAfterMs = toServerEpochMs(destroyAfterText);
  if (Number.isNaN(destroyAfterMs)) return false;
  return Date.now() >= destroyAfterMs;
}

async function loadUserAccountProvisionState() {
  if (!canLoadUserAccountProvision()) {
    userAccountProvisionHasNew.value = false;
    return;
  }
  try {
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    const r = await client.userProvisionMessages(60);
    const items = Array.isArray(r.messages) ? r.messages : [];
    userAccountProvisionHasNew.value = items.some((x) => {
      if (isProvisionMessageDestroyedLike(x)) return false;
      return !String(x?.first_decrypted_at || "").trim();
    });
  } catch (e: any) {
    if (e?.status === 404 || e?.status === 403 || e?.status === 401) {
      userAccountProvisionHasNew.value = false;
      return;
    }
    userAccountProvisionHasNew.value = false;
  }
}

function resetUserAccountProvisionPolling(force = false) {
  clearUserAccountProvisionTimer();
  if (route.path.startsWith("/admin/demo")) return;
  if (!isDocumentVisible()) return;
  const now = Date.now();
  if (force || now - lastProvisionPollAt >= NAV_POLL_COOLDOWN_MS) {
    lastProvisionPollAt = now;
    loadUserAccountProvisionState();
  }
  if (!canLoadUserAccountProvision()) return;
  userAccountProvisionTimer = setInterval(() => {
    if (!isDocumentVisible()) return;
    lastProvisionPollAt = Date.now();
    loadUserAccountProvisionState();
  }, navPollIntervalMs.value);
}

function onVisibilityChange() {
  if (!isDocumentVisible()) {
    clearReviewTodoTimer();
    clearUserNoticeTimer();
    clearUserPointsTimer();
    clearUserAccountProvisionTimer();
    return;
  }
  resetReviewTodoPolling();
  resetUserNoticePolling();
  resetUserPointsPolling();
  resetUserAccountProvisionPolling();
}

watch(
  () => [authState.authenticated, authState.role, authState.canReviewRequests, settingsState.baseUrl, authState.csrfToken],
  () => {
    resetReviewTodoPolling(true);
    resetUserNoticePolling(true);
    resetUserPointsPolling(true);
    resetUserAccountProvisionPolling(true);
  },
  { immediate: true },
);

watch(isMobile, (mobile) => {
  if (!mobile) {
    mobileMenuOpen.value = false;
    mobileSearchOpen.value = false;
  }
});

watch(
  () => [mobileMenuOpen.value, mobileSearchOpen.value],
  ([menuOpen, searchOpen]) => {
    if (typeof document === "undefined") return;
    document.body.style.overflow = (menuOpen || searchOpen) ? "hidden" : "";
  },
);

watch(
  () => route.path,
  () => {
    if (isMobile.value) {
      mobileMenuOpen.value = false;
      mobileSearchOpen.value = false;
    }
    resetReviewTodoPolling(false);
    resetUserNoticePolling(false);
    resetUserPointsPolling(false);
    resetUserAccountProvisionPolling(false);
  },
);

function onGPURequestsUpdatedEvent(event: Event) {
  const count = Number((event as CustomEvent)?.detail?.pending_incoming_count || 0);
  userGPURequestPendingCount.value = Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 0;
}

async function loadUserGPURequestBadge() {
  if (!canLoadUserPoints()) {
    userGPURequestPendingCount.value = 0;
    return;
  }
  try {
    const client = new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
    const r = await client.userNodeGPURequests();
    const count = Number(r.pending_incoming_count || 0);
    userGPURequestPendingCount.value = Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 0;
  } catch {
    // ignore
  }
}

onMounted(() => {
  window.addEventListener("gpuops-announcement-seen", loadUserNoticeState);
  window.addEventListener("gpuops-points-seen", loadUserPointsState);
  window.addEventListener("gpuops-open-notice-drawer", onOpenNoticeDrawerEvent);
  window.addEventListener("gpuops-gpu-requests-updated", onGPURequestsUpdatedEvent);
  document.addEventListener("visibilitychange", onVisibilityChange);
  window.addEventListener("keydown", onFeatureSearchShortcut);
  void loadUserGPURequestBadge();
});

onBeforeUnmount(() => {
  clearReviewTodoTimer();
  clearUserNoticeTimer();
  clearUserPointsTimer();
  clearUserAccountProvisionTimer();
  if (typeof document !== "undefined") {
    document.body.style.overflow = "";
  }
  window.removeEventListener("gpuops-announcement-seen", loadUserNoticeState);
  window.removeEventListener("gpuops-points-seen", loadUserPointsState);
  window.removeEventListener("gpuops-open-notice-drawer", onOpenNoticeDrawerEvent);
  window.removeEventListener("gpuops-gpu-requests-updated", onGPURequestsUpdatedEvent);
  document.removeEventListener("visibilitychange", onVisibilityChange);
  window.removeEventListener("keydown", onFeatureSearchShortcut);
});
</script>

<style scoped>
.shell {
  position: relative;
  min-height: 100vh;
  background: transparent;
}
.aside {
  position: sticky;
  top: 0;
  z-index: 20;
  height: 100vh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border-right: 1px solid rgba(125, 159, 203, .14);
  background:
    radial-gradient(340px 260px at -18% -3%, rgba(37, 99, 235, .32), transparent 68%),
    radial-gradient(280px 360px at 118% 62%, rgba(8, 145, 178, .16), transparent 72%),
    linear-gradient(175deg, #121d32 0%, #0d1729 52%, #091321 100%);
  box-shadow: 7px 0 28px rgba(15, 23, 42, .11), inset -1px 0 0 rgba(255, 255, 255, .025);
}
.brand {
  position: relative;
  z-index: 1;
  display: flex;
  gap: 11px;
  align-items: center;
  min-height: 78px;
  padding: 15px 13px 14px 15px;
  border-bottom: 1px solid rgba(148, 163, 184, .12);
  color: #f8fafc;
  background: linear-gradient(180deg, rgba(255, 255, 255, .035), transparent);
}
.brand-mark {
  width: 39px;
  height: 39px;
  display: grid;
  place-items: center;
  flex: 0 0 auto;
  border: 1px solid rgba(165, 243, 252, .24);
  border-radius: 12px;
  color: #ecfeff;
  background:
    radial-gradient(circle at 25% 15%, rgba(255, 255, 255, .28), transparent 42%),
    linear-gradient(135deg, rgba(37, 99, 235, .92), rgba(8, 145, 178, .8));
  box-shadow: 0 9px 22px rgba(2, 132, 199, .2), inset 0 1px 0 rgba(255, 255, 255, .28);
}
.brand-copy {
  min-width: 0;
  flex: 1;
}
.brand-title {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: #f8fbff;
  font-size: 13px;
  font-weight: 800;
  letter-spacing: .055em;
}
.brand-sub {
  margin-top: 2px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 12px;
  color: rgba(185, 204, 228, .72);
}
.menu {
  position: relative;
  z-index: 1;
  flex: 1;
  min-height: 0;
  overflow-y: scroll;
  border-right: none;
  padding: 12px 9px 28px;
  background: transparent;
  scrollbar-width: thin;
  scrollbar-color: rgba(125, 155, 194, .46) transparent;
}
.menu::-webkit-scrollbar {
  width: 8px;
}
.menu::-webkit-scrollbar-track {
  background: transparent;
}
.menu::-webkit-scrollbar-thumb {
  border: 2px solid transparent;
  border-radius: 999px;
  background: rgba(125, 155, 194, .46);
  background-clip: padding-box;
}
.menu::-webkit-scrollbar-thumb:hover {
  background: rgba(191, 219, 254, .62);
  background-clip: padding-box;
}
.menu :deep(.el-menu) {
  border-right: none !important;
  background: transparent !important;
}
.menu :deep(.el-sub-menu .el-menu) {
  margin: 1px 0 9px 13px;
  padding: 3px 3px 4px 7px;
  border-left: 1px solid rgba(125, 159, 203, .16);
  border-radius: 0 10px 10px 0;
  background: linear-gradient(90deg, rgba(255, 255, 255, .025), transparent) !important;
}
.menu :deep(.el-sub-menu__title) {
  height: 44px;
  margin: 1px 0;
  padding: 0 12px !important;
  color: #c5d2e4 !important;
  border: 1px solid transparent;
  border-radius: 11px;
  font-size: 13px;
  font-weight: 700;
  letter-spacing: .01em;
  transition: color .16s ease, background .16s ease, border-color .16s ease;
}
.menu :deep(.el-sub-menu__title:hover) {
  color: #ffffff !important;
  border-color: rgba(125, 159, 203, .12);
  background: rgba(255, 255, 255, .045) !important;
}
.menu :deep(.el-sub-menu.is-active > .el-sub-menu__title) {
  color: #edf6ff !important;
}
.menu :deep(.el-sub-menu__icon-arrow) {
  color: rgba(166, 190, 221, .8) !important;
  font-size: 11px;
}
.menu :deep(.el-menu-item) {
  position: relative;
  height: 38px;
  padding: 0 11px !important;
  color: #9eafc5 !important;
  border: 1px solid transparent;
  border-radius: 9px;
  font-size: 12px;
  transition: color .16s ease, background .16s ease, border-color .16s ease, transform .16s ease;
}
.menu :deep(.el-sub-menu .el-menu-item) {
  min-width: auto;
  margin: 2px 0;
}
.menu :deep(.el-sub-menu .el-menu-item::before) {
  content: "";
  width: 5px;
  height: 5px;
  margin-right: 9px;
  flex: 0 0 auto;
  border-radius: 50%;
  background: #526780;
  transition: background .16s ease, box-shadow .16s ease;
}
.menu :deep(.el-menu-item:hover) {
  color: #ffffff !important;
  border-color: rgba(96, 165, 250, .1);
  background: rgba(59, 130, 246, .11) !important;
  transform: translateX(1px);
}
.menu :deep(.el-menu-item.is-active) {
  color: #ffffff !important;
  border-color: rgba(125, 211, 252, .16);
  background:
    radial-gradient(120px 42px at 12% 50%, rgba(34, 211, 238, .17), transparent 72%),
    linear-gradient(90deg, rgba(37, 99, 235, .82), rgba(37, 99, 235, .48)) !important;
  border-radius: 9px;
  font-weight: 700;
  box-shadow: 0 7px 18px rgba(30, 64, 175, .18), inset 0 1px 0 rgba(255, 255, 255, .12);
  transform: none;
}
.menu :deep(.el-sub-menu .el-menu-item.is-active::before) {
  background: #67e8f9;
  box-shadow: 0 0 0 4px rgba(34, 211, 238, .12);
}
.menu :deep(.demo-menu-item) {
  justify-content: flex-start;
}
.menu :deep(.menu-demo-tag) {
  height: 18px;
  margin-left: auto;
  padding: 0 5px;
  border-color: rgba(251, 191, 36, .24) !important;
  color: #fde68a !important;
  background: rgba(180, 83, 9, .32) !important;
  font-size: 8px;
  font-weight: 850;
  letter-spacing: .06em;
}
.menu :deep(.el-badge__content.is-fixed) {
  top: 7px;
  right: 1px;
  border: 2px solid #122039;
  box-shadow: 0 2px 7px rgba(0, 0, 0, .22);
}
.menu :deep(.el-menu-item.is-disabled) {
  color: rgba(226, 232, 240, 0.7) !important;
}
.header {
  position: sticky;
  top: 0;
  z-index: 19;
  min-height: 64px;
  height: auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 22px;
  border-bottom: 1px solid rgba(255, 255, 255, .7);
  background: rgba(255, 255, 255, .94);
  box-shadow: 0 4px 18px rgba(15, 23, 42, .045), inset 0 -1px 0 rgba(148, 163, 184, .08);
}
.header-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 260px;
}
.controller-toggle {
  color: #475569;
  font-weight: 650;
  padding: 0;
}
.controller-editor {
  display: flex;
  align-items: center;
  gap: 8px;
}
.muted {
  color: #475569;
}
.header-search {
  width: min(430px, 34vw);
  min-width: 250px;
  flex: 0 1 430px;
}
.header-search :deep(.el-autocomplete) {
  width: 100%;
}
.header-search :deep(.el-input__wrapper) {
  min-height: 38px;
  padding-left: 12px;
  border: 1px solid rgba(203, 213, 225, .62);
  border-radius: 12px !important;
  background:
    radial-gradient(150px 40px at 8% 0%, rgba(59, 130, 246, .08), transparent 72%),
    rgba(248, 250, 252, .88) !important;
  box-shadow: 0 4px 14px rgba(15, 23, 42, .035) !important;
}
.header-search :deep(.el-input__wrapper:hover) {
  border-color: rgba(96, 165, 250, .58);
  box-shadow: 0 5px 16px rgba(37, 99, 235, .08) !important;
}
.header-search :deep(.el-input__wrapper.is-focus) {
  border-color: rgba(59, 130, 246, .72);
  box-shadow: 0 0 0 3px rgba(59, 130, 246, .1), 0 7px 18px rgba(37, 99, 235, .08) !important;
}
.header-search kbd {
  padding: 2px 6px;
  border: 1px solid #d8e0eb;
  border-bottom-width: 2px;
  border-radius: 6px;
  color: #8290a3;
  background: rgba(255, 255, 255, .8);
  font-family: inherit;
  font-size: 9px;
  line-height: 1.25;
  white-space: nowrap;
}
:global(.feature-search-popper) {
  border: 1px solid rgba(203, 213, 225, .78) !important;
  border-radius: 14px !important;
  background: linear-gradient(145deg, rgba(255,255,255,.99), rgba(245,248,253,.98)) !important;
  box-shadow: 0 18px 48px rgba(15, 23, 42, .15) !important;
}
:global(.feature-search-popper .el-autocomplete-suggestion__wrap) {
  max-height: min(62vh, 460px);
  padding: 7px;
}
:global(.feature-search-popper .el-autocomplete-suggestion li) {
  height: auto;
  min-height: 52px;
  margin: 2px 0;
  padding: 8px 10px;
  border-radius: 9px;
  line-height: 1.35;
}
:global(.feature-search-popper .el-autocomplete-suggestion li.highlighted),
:global(.feature-search-popper .el-autocomplete-suggestion li:hover) {
  background: linear-gradient(90deg, rgba(219, 234, 254, .76), rgba(238, 242, 255, .58));
}
.feature-search-option {
  min-width: 0;
  display: grid;
  gap: 3px;
}
.feature-search-option > div {
  min-width: 0;
  display: flex;
  align-items: baseline;
  gap: 8px;
}
.feature-search-option strong {
  color: #1e293b;
  font-size: 13px;
}
.feature-search-option span {
  overflow: hidden;
  color: #3b82f6;
  font-size: 10px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.feature-search-option small {
  overflow: hidden;
  color: #8491a4;
  font-size: 10px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.header-right {
  display: flex;
  gap: 8px;
  align-items: center;
  flex: 0 0 auto;
}
.notice-trigger {
  height: 36px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 0 12px;
  border: 1px solid #dbe3ef;
  border-radius: 10px;
  color: #1e293b;
  background: rgba(255, 255, 255, .88);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: border-color .2s ease, box-shadow .2s ease, color .2s ease;
}
.notice-trigger:hover {
  border-color: #93b4e8;
  color: #1d4ed8;
  box-shadow: 0 4px 12px rgba(37, 99, 235, .1);
}
.notice-badge {
  display: inline-flex;
  align-items: center;
}
.user-menu-trigger {
  min-width: 148px;
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 6px 10px 6px 7px;
  border: 1px solid #dbe3ef;
  border-radius: 12px;
  color: #0f172a;
  background: rgba(255, 255, 255, .88);
  cursor: pointer;
  transition: border-color .2s ease, box-shadow .2s ease;
}
.user-menu-trigger:hover {
  border-color: #93b4e8;
  box-shadow: 0 5px 16px rgba(37, 99, 235, .1);
}
.user-avatar {
  width: 30px;
  height: 30px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  border-radius: 9px;
  color: #fff;
  background: linear-gradient(135deg, #2563eb, #38bdf8);
  font-size: 13px;
  font-weight: 800;
}
.user-meta {
  min-width: 0;
  display: flex;
  flex: 1;
  flex-direction: column;
  align-items: flex-start;
  line-height: 1.2;
}
.user-meta strong {
  max-width: 120px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
}
.user-meta small {
  margin-top: 2px;
  color: #64748b;
  font-size: 11px;
}
.main {
  width: 100%;
  min-width: 0;
  padding: 22px;
  position: relative;
  z-index: 1;
}
.content-shell {
  min-width: 0;
  flex-direction: column;
}
.mobile-mask {
  position: fixed;
  inset: 0;
  z-index: 1100;
  background: rgba(15, 23, 42, 0.48);
}
.mobile-drawer-close {
  width: 34px;
  height: 34px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  border: 1px solid rgba(148, 163, 184, 0.22);
  border-radius: 10px;
  color: #cbd5e1;
  background: rgba(255, 255, 255, 0.06);
  cursor: pointer;
}
.mobile-aside-footer {
  padding: 10px 12px calc(14px + env(safe-area-inset-bottom, 0px));
  border-top: 1px solid rgba(148, 163, 184, 0.14);
  background: rgba(9, 19, 33, 0.72);
}
.mobile-conn-toggle {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border: 1px solid rgba(148, 163, 184, 0.2);
  border-radius: 10px;
  color: #cbd5e1;
  background: rgba(255, 255, 255, 0.05);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.mobile-conn-editor {
  margin-top: 8px;
  display: flex;
  gap: 6px;
  align-items: center;
}
.mobile-header {
  min-height: calc(48px + env(safe-area-inset-top, 0px)) !important;
  height: auto !important;
  padding: env(safe-area-inset-top, 0px) 8px 0 !important;
  display: flex !important;
  align-items: center !important;
  justify-content: space-between !important;
  flex-wrap: nowrap !important;
  gap: 6px !important;
  background: #ffffff !important;
  border-bottom: 1px solid #e2e8f0 !important;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04) !important;
}
.mobile-bar-left {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex: 1;
}
.mobile-page-title {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: #0f172a;
  font-size: 16px;
  font-weight: 750;
  letter-spacing: -0.02em;
}
.mobile-bar-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}
.mobile-icon-btn {
  width: 38px;
  height: 38px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0;
  border: none;
  border-radius: 10px;
  color: #1e293b;
  background: transparent;
  cursor: pointer;
}
.mobile-icon-btn:active {
  background: #f1f5f9;
}
.mobile-lang-btn {
  min-width: 34px;
  height: 32px;
  padding: 0 8px;
  border: 1px solid #dbe3ef;
  border-radius: 8px;
  color: #334155;
  background: #f8fafc;
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
}
.mobile-avatar-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  border-radius: 10px;
  background: transparent;
  cursor: pointer;
}
.mobile-dropdown-user {
  color: #475569;
  font-size: 12px;
  font-weight: 600;
}
.mobile-search-sheet {
  position: fixed;
  inset: 0;
  z-index: 1300;
  background: rgba(15, 23, 42, 0.46);
  display: flex;
  align-items: flex-start;
  justify-content: center;
}
.mobile-search-panel {
  width: 100%;
  max-height: 82dvh;
  display: flex;
  flex-direction: column;
  padding: calc(10px + env(safe-area-inset-top, 0px)) 12px 14px;
  border-radius: 0 0 18px 18px;
  background: #ffffff;
  box-shadow: 0 12px 30px rgba(15, 23, 42, 0.16);
}
.mobile-search-bar {
  display: flex;
  align-items: center;
  gap: 8px;
}
.mobile-search-cancel {
  flex: 0 0 auto;
  padding: 6px 8px;
  border: none;
  background: transparent;
  color: #2563eb;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
}
.mobile-search-list {
  margin-top: 10px;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.mobile-search-item {
  width: 100%;
  padding: 11px 12px;
  border: 1px solid #edf2f7;
  border-radius: 11px;
  background: #f8fafc;
  text-align: left;
  cursor: pointer;
}
.mobile-search-item:active {
  background: #eff6ff;
  border-color: #bfdbfe;
}
.mobile-search-item-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}
.mobile-search-item-head strong {
  color: #0f172a;
  font-size: 14px;
}
.mobile-search-item-head span {
  color: #2563eb;
  font-size: 11px;
  font-weight: 600;
  flex-shrink: 0;
}
.mobile-search-item small {
  display: block;
  margin-top: 3px;
  color: #64748b;
  font-size: 12px;
  line-height: 1.35;
}
.mobile-search-empty {
  padding: 24px 0;
  text-align: center;
  color: #94a3b8;
  font-size: 13px;
}
.mobile-tabbar {
  position: fixed;
  left: 0;
  right: 0;
  bottom: 0;
  z-index: 1050;
  display: flex;
  align-items: stretch;
  justify-content: space-around;
  min-height: calc(56px + env(safe-area-inset-bottom, 0px));
  padding: 4px 4px calc(4px + env(safe-area-inset-bottom, 0px));
  background: #ffffff;
  border-top: 1px solid #e2e8f0;
  box-shadow: 0 -2px 10px rgba(15, 23, 42, 0.04);
}
.mobile-tab-item {
  flex: 1 1 0;
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
  padding: 4px 2px;
  border: none;
  border-radius: 10px;
  background: transparent;
  color: #64748b;
  cursor: pointer;
}
.mobile-tab-item.active {
  color: #2563eb;
}
.mobile-tab-icon {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
}
.mobile-tab-label {
  font-size: 11px;
  font-weight: 650;
  line-height: 1.1;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}
.mobile-tab-dot {
  position: absolute;
  top: 0;
  right: -2px;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #ef4444;
  border: 1.5px solid #ffffff;
}
.mobile-tab-badge {
  position: absolute;
  top: -4px;
  right: -10px;
  min-width: 16px;
  height: 16px;
  padding: 0 4px;
  border-radius: 999px;
  background: #ef4444;
  color: #ffffff;
  font-style: normal;
  font-size: 10px;
  font-weight: 700;
  line-height: 16px;
  text-align: center;
}

.mobile-shell {
  overflow-x: hidden;
}
.mobile-shell .aside {
  position: fixed;
  top: 0;
  left: 0;
  bottom: 0;
  width: min(82vw, 286px) !important;
  height: 100dvh;
  z-index: 1200;
  background: #0f172a;
  box-shadow: 6px 0 24px rgba(15, 23, 42, 0.25);
  transform: translate3d(-104%, 0, 0);
  transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
  will-change: transform;
}
.mobile-shell.mobile-menu-open .aside {
  transform: translate3d(0, 0, 0);
}
.mobile-shell .brand {
  min-height: 60px;
  padding: calc(12px + env(safe-area-inset-top, 0px)) 12px 12px 14px;
}
.mobile-shell .menu :deep(.el-sub-menu__title) {
  height: 44px;
  font-size: 14px;
}
.mobile-shell .menu :deep(.el-menu-item) {
  height: 44px;
  font-size: 13.5px;
}
.mobile-shell .main.mobile-main {
  padding: 8px 10px calc(68px + env(safe-area-inset-bottom, 0px));
}
</style>

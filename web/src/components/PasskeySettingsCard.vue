<template>
  <el-card v-if="allowed" class="passkey-card">
    <template #header>
      <div class="row">
        <h3 class="title">
          通行密钥
          <InfoTip
            :items="[
              '支持 Bitwarden、Touch ID、Windows Hello 及硬件安全密钥等标准 WebAuthn 通行密钥。',
              '需通过 HTTPS 域名（如 dash.example.org）或 localhost 访问。',
              '使用通行密钥登录时可直接跳过密码、双重验证和人机验证。',
            ]"
          />
        </h3>
        <el-button :loading="loading" @click="loadList">刷新</el-button>
      </div>
    </template>

    <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />
    <el-alert v-if="success" :title="success" type="success" show-icon class="mb" />

    <el-alert
      v-if="!supported"
      title="当前浏览器不支持通行密钥（WebAuthn）。"
      type="warning"
      show-icon
      :closable="false"
      class="mb"
    />
    <el-alert
      v-else-if="!secureContext"
      title="通行密钥仅支持在 HTTPS 域名或 localhost 下使用，当前连接无法创建或验证通行密钥。"
      type="warning"
      show-icon
      :closable="false"
      class="mb"
    />

    <div class="add-row mb">
      <el-input
        v-model="newName"
        maxlength="60"
        placeholder="密钥名称，例如 Bitwarden / MacBook Touch ID"
        style="max-width: 340px"
        :disabled="!canRegister || registering"
        @keyup.enter="registerPasskey"
      />
      <el-button type="primary" :loading="registering" :disabled="!canRegister" @click="registerPasskey">
        添加通行密钥
      </el-button>
    </div>

    <el-table :data="items" stripe size="small" empty-text="暂未绑定通行密钥">
      <el-table-column prop="name" label="名称" min-width="180">
        <template #default="{ row }">
          <span class="passkey-name">{{ row.name || "未命名通行密钥" }}</span>
          <el-tag v-if="row.backup_state" size="small" type="success" effect="plain" style="margin-left: 6px">已同步</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="创建时间" width="180">
        <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="最近使用" width="180">
        <template #default="{ row }">{{ row.last_used_at ? fmtTime(row.last_used_at) : "尚未使用" }}</template>
      </el-table-column>
      <el-table-column label="操作" width="160">
        <template #default="{ row }">
          <el-button size="small" link type="primary" @click="renamePasskey(row)">重命名</el-button>
          <el-button size="small" link type="danger" @click="deletePasskey(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>
  </el-card>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { ApiClient, type PasskeyItem } from "../lib/api";
import { authState, refreshAuth } from "../lib/authStore";
import { settingsState } from "../lib/settingsStore";
import { formatServerDateTime } from "../lib/time";
import { createPasskeyCredential, isPasskeySupported, isWebAuthnSecureContext } from "../lib/webauthn";
import InfoTip from "./InfoTip.vue";

const loading = ref(false);
const registering = ref(false);
const error = ref("");
const success = ref("");
const allowed = ref(authState.passkeyAllowed);
const items = ref<PasskeyItem[]>([]);
const newName = ref("");

const supported = computed(() => isPasskeySupported());
const secureContext = computed(() => isWebAuthnSecureContext());
const canRegister = computed(() => allowed.value && supported.value && secureContext.value);

function client() {
  return new ApiClient(settingsState.baseUrl, { csrfToken: authState.csrfToken });
}

function fmtTime(v: string): string {
  return formatServerDateTime(v);
}

async function loadList() {
  loading.value = true;
  error.value = "";
  try {
    const resp = await client().authPasskeysList();
    allowed.value = !!resp.allowed;
    items.value = resp.items ?? [];
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  } finally {
    loading.value = false;
  }
}

async function registerPasskey() {
  if (!canRegister.value) return;
  registering.value = true;
  error.value = "";
  success.value = "";
  try {
    const begin = await client().authPasskeyRegisterBegin();
    const credential = await createPasskeyCredential(begin.publicKey);
    const label = newName.value.trim() || "通行密钥";
    await client().authPasskeyRegisterFinish(begin.challenge_id, label, credential);
    newName.value = "";
    success.value = "通行密钥已添加，后续可在登录页直接一键登录。";
    ElMessage.success("通行密钥添加成功");
    await Promise.all([loadList(), refreshAuth()]);
  } catch (e: any) {
    if (e?.name === "NotAllowedError") {
      error.value = "已取消通行密钥创建或验证超时。";
    } else if (e?.name === "InvalidStateError") {
      error.value = "当前设备或密码管理器中已存在该账号的通行密钥。";
    } else {
      error.value = e?.message ?? String(e);
    }
  } finally {
    registering.value = false;
  }
}

async function renamePasskey(row: PasskeyItem) {
  try {
    const { value } = await ElMessageBox.prompt("请输入新的通行密钥名称", "重命名通行密钥", {
      inputValue: row.name || "",
      confirmButtonText: "保存",
      cancelButtonText: "取消",
      inputValidator: (v) => (String(v || "").trim() ? true : "名称不能为空"),
    });
    const nextName = String(value || "").trim();
    await client().authPasskeyRename(row.id, nextName);
    ElMessage.success("已更新名称");
    await loadList();
  } catch (e: any) {
    if (e === "cancel" || e === "close") return;
    error.value = e?.message ?? String(e);
  }
}

async function deletePasskey(row: PasskeyItem) {
  try {
    const label = row.name || "未命名通行密钥";
    await ElMessageBox.confirm(`确认删除通行密钥「${label}」？删除后将无法用它登录。`, "删除通行密钥", {
      type: "warning",
      confirmButtonText: "确认删除",
      cancelButtonText: "取消",
    });
    await client().authPasskeyDelete(row.id);
    ElMessage.success("已删除通行密钥");
    await Promise.all([loadList(), refreshAuth()]);
  } catch (e: any) {
    if (e === "cancel" || e === "close") return;
    error.value = e?.message ?? String(e);
  }
}

onMounted(() => {
  void loadList();
});
</script>

<style scoped>
.passkey-card {
  margin-top: 16px;
}
.row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: #0f172a;
  display: inline-flex;
  align-items: center;
}
.mb {
  margin-bottom: 12px;
}
.add-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.passkey-name {
  font-weight: 600;
  color: #0f172a;
}
</style>

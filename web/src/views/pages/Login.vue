<template>
  <div class="login-shell" :class="{ 'is-mobile-login': isMobile }">
    <template v-if="!isMobile">
      <div class="aurora aurora-a" />
      <div class="aurora aurora-b" />
    </template>

    <div class="login-layout">
      <section v-if="!isMobile" class="intro">
        <div class="intro-badge">{{ authState.platformName }}</div>
        <div class="lang-switch-wrap">
          <el-button text class="lang-switch" @click="toggleUiLanguage">{{ uiLocaleState.language === "en" ? "中" : "EN" }}</el-button>
        </div>
        <h1>{{ t("欢迎登录平台", "Welcome Back") }}</h1>
        <p>{{ t("统一管理 GPU 资源、平台账号与计费状态。", "Manage GPU resources, platform accounts, and billing in one place.") }}</p>
      </section>

      <section class="panel">
        <div v-if="isMobile" class="mobile-login-topbar">
          <span class="mobile-brand-pill">{{ authState.platformName }}</span>
          <button type="button" class="mobile-lang-toggle" @click="toggleUiLanguage">
            {{ uiLocaleState.language === "en" ? "中" : "EN" }}
          </button>
        </div>
        <div class="brand">
          <el-icon :size="isMobile ? 32 : 40"><Cpu /></el-icon>
          <div>
            <h2>{{ t("账号登录", "Sign In") }}</h2>
            <p>{{ t("请输入平台账号与密码", "Enter your platform account and password") }}</p>
          </div>
        </div>

        <el-alert v-if="error" :title="error" type="error" show-icon class="mb" />

        <el-form label-position="top" class="login-form">
          <el-form-item :label="t('用户名', 'Username')">
            <el-input
              v-model="username"
              size="large"
              autocomplete="username webauthn"
              :prefix-icon="User"
              :placeholder="t('请输入平台账号', 'Enter your platform account')"
              @keyup.enter="doLogin"
            />
          </el-form-item>
          <el-form-item :label="t('密码', 'Password')">
            <el-input
              v-model="password"
              size="large"
              type="password"
              show-password
              autocomplete="current-password"
              :prefix-icon="Key"
              :placeholder="t('请输入密码', 'Enter your password')"
              @keyup.enter="doLogin"
            />
          </el-form-item>
          <el-form-item v-if="showTotpInput" :label="t('双重验证码', '2FA Code')">
            <el-input
              v-model="totpCode"
              size="large"
              maxlength="6"
              :prefix-icon="Lock"
              :placeholder="t('请输入 6 位动态验证码', 'Enter the 6-digit authenticator code')"
              @keyup.enter="doLogin"
            />
            <div class="captcha-tip">{{ t("支持微软验证器、数盾等标准 TOTP 应用。未开启 2FA 的账号可留空。", "Supports Microsoft Authenticator and standard TOTP apps. Leave blank if 2FA is not enabled.") }}</div>
          </el-form-item>
          <el-form-item :label="t('安全验证', 'Security Check')">
            <div class="captcha-wrap">
              <TurnstileWidget
                v-if="captchaProvider === 'turnstile' && turnstileSiteKey"
                :key="captchaRenderKey"
                :sitekey="turnstileSiteKey"
                :action="turnstileAction"
                :language="uiLocaleState.language === 'en' ? 'en' : 'zh-CN'"
                @verified="onTurnstileVerified"
                @expired="captchaToken = ''"
                @error="captchaToken = ''"
              />
              <template v-else>
                <div class="captcha-head">
                  <div class="captcha-title">{{ captchaQuestionLabel }}</div>
                  <el-button text type="primary" :loading="captchaLoading" @click="loadCaptcha">{{ t("换一题", "Refresh") }}</el-button>
                </div>
                <el-radio-group v-model="captchaOption" class="captcha-options">
                  <el-radio-button v-for="(op, idx) in captchaOptions" :key="`${captchaId}-${idx}-${op}`" :label="idx">
                    {{ op }}
                  </el-radio-button>
                </el-radio-group>
              </template>
            </div>
          </el-form-item>
        </el-form>

        <el-button :loading="loading" type="primary" class="login-btn" size="large" @click="doLogin">{{ t("立即登录", "Sign In") }}</el-button>

        <el-button
          v-if="canUsePasskeyLogin"
          :loading="passkeyLoading"
          class="passkey-login-btn"
          size="large"
          plain
          @click="doPasskeyLogin"
        >
          <el-icon style="margin-right: 6px"><Key /></el-icon>
          {{ t("使用通行密钥登录", "Sign in with Passkey") }}
        </el-button>

        <div class="actions">
          <router-link to="/register">{{ t("注册申请", "Register") }}</router-link>
          <router-link to="/forgot-password">{{ t("找回密码", "Forgot Password") }}</router-link>
        </div>
      </section>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { login, loginWithPasskey, authState } from "../../lib/authStore";
import { ApiClient, type PasskeyCeremonyBeginResp } from "../../lib/api";
import {
  getPasskeyAssertion,
  isConditionalPasskeyAvailable,
  isPasskeySupported,
  isWebAuthnSecureContext,
} from "../../lib/webauthn";
import { settingsState } from "../../lib/settingsStore";
import { pickText, toggleUiLanguage, uiLocaleState } from "../../lib/uiLocale";
import { deviceState } from "../../lib/device";
import { Cpu, Key, Lock, User } from "@element-plus/icons-vue";
import TurnstileWidget from "../../components/TurnstileWidget.vue";

const router = useRouter();
const isMobile = computed(() => deviceState.isMobile);
const loading = ref(false);
const passkeyLoading = ref(false);
const canUsePasskeyLogin = computed(() => isPasskeySupported() && isWebAuthnSecureContext());
let prefetchedPasskey: { data: PasskeyCeremonyBeginResp; fetchedAt: number } | null = null;
let conditionalAbort: AbortController | null = null;
let conditionalPending: Promise<void> | null = null;

async function stopConditionalPasskey() {
  if (conditionalAbort) {
    conditionalAbort.abort();
    conditionalAbort = null;
  }
  if (conditionalPending) {
    try {
      await Promise.race([conditionalPending, new Promise((resolve) => setTimeout(resolve, 120))]);
    } catch {
      // ignore
    }
    conditionalPending = null;
  }
}

async function prefetchPasskeyChallenge(): Promise<PasskeyCeremonyBeginResp | null> {
  if (!canUsePasskeyLogin.value) return null;
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const data = await client.authPasskeyLoginBegin("");
    prefetchedPasskey = { data, fetchedAt: Date.now() };
    return data;
  } catch {
    prefetchedPasskey = null;
    return null;
  }
}

async function startConditionalPasskey() {
  // 移动端部分浏览器同时挂起 conditional 请求会与点击按钮触发的 credentials.get 冲突导致秒报 NotAllowedError
  if (!canUsePasskeyLogin.value || isMobile.value) return;
  const available = await isConditionalPasskeyAvailable();
  if (!available) return;
  await stopConditionalPasskey();
  const run = (async () => {
    try {
      const client = new ApiClient(settingsState.baseUrl);
      const begin = await client.authPasskeyLoginBegin("");
      const controller = new AbortController();
      conditionalAbort = controller;
      const credential = await getPasskeyAssertion(begin.publicKey, {
        mediation: "conditional",
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      passkeyLoading.value = true;
      error.value = "";
      await loginWithPasskey(begin.challenge_id, credential);
      await navigateAfterLogin();
    } catch (e: any) {
      if (e?.name === "AbortError" || e?.name === "NotAllowedError") return;
    } finally {
      passkeyLoading.value = false;
    }
  })();
  conditionalPending = run;
  await run;
}
const error = ref("");
const username = ref("");
const password = ref("");
const totpCode = ref("");
const showTotpInput = ref(false);
const captchaLoading = ref(false);
const captchaProvider = ref<"numeric" | "turnstile">("numeric");
const captchaId = ref("");
const captchaQuestion = ref("");
const captchaOptions = ref<number[]>([]);
const captchaOption = ref<number | null>(null);
const captchaToken = ref("");
const turnstileSiteKey = ref("");
const turnstileAction = ref("login");
const captchaRenderKey = ref(0);
const captchaQuestionLabel = computed(() => captchaQuestion.value || t("验证码加载中...", "Loading captcha..."));

function t(zh: string, en: string): string {
  return pickText(zh, en);
}

async function loadCaptcha() {
  captchaLoading.value = true;
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const r = await client.authLoginCaptcha();
    captchaProvider.value = r.provider === "turnstile" ? "turnstile" : "numeric";
    turnstileSiteKey.value = String(r.site_key || "").trim();
    turnstileAction.value = String(r.action || "login").trim() || "login";
    captchaToken.value = "";
    captchaRenderKey.value += 1;
    captchaId.value = String(r.captcha_id || "").trim();
    captchaQuestion.value = String(r.question || "").trim();
    captchaOptions.value = Array.isArray(r.options) ? r.options.map((v) => Number(v)) : [];
    captchaOption.value = null;
  } catch {
    captchaProvider.value = "numeric";
    turnstileSiteKey.value = "";
    captchaToken.value = "";
    captchaId.value = "";
    captchaQuestion.value = t("验证码加载失败，请稍后重试", "Captcha failed to load. Try again later.");
    captchaOptions.value = [];
    captchaOption.value = null;
  } finally {
    captchaLoading.value = false;
  }
}

function onTurnstileVerified(token: string) {
  captchaToken.value = String(token || "").trim();
}

async function navigateAfterLogin() {
  if (authState.role === "admin") {
    await router.push(authState.setupCompleted ? "/admin/board" : "/admin/setup");
  } else if (authState.role === "power_user") {
    if (authState.canViewBoard) {
      await router.push("/admin/board");
    } else if (authState.canViewNodes) {
      await router.push("/admin/nodes");
    } else if (authState.canReviewRequests) {
      await router.push("/admin/requests");
    } else {
      await router.push("/user/balance");
    }
  } else {
    await router.push("/user/balance");
  }
}

async function doPasskeyLogin() {
  if (!canUsePasskeyLogin.value || passkeyLoading.value) return;
  passkeyLoading.value = true;
  error.value = "";
  await stopConditionalPasskey();
  try {
    const client = new ApiClient(settingsState.baseUrl);
    const uname = username.value.trim();
    let begin: PasskeyCeremonyBeginResp;
    // 未填写用户名时优先使用预取的挑战，保证在点击手势内同步唤起密码管理器（Bitwarden 等），避免移动端超时。
    if (!uname && prefetchedPasskey && Date.now() - prefetchedPasskey.fetchedAt < 240_000) {
      begin = prefetchedPasskey.data;
      prefetchedPasskey = null;
    } else {
      begin = await client.authPasskeyLoginBegin(uname);
    }
    const credential = await getPasskeyAssertion(begin.publicKey);
    await loginWithPasskey(begin.challenge_id, credential);
    await navigateAfterLogin();
  } catch (e: any) {
    if (e?.name === "NotAllowedError") {
      const detail = String(e?.message || "").trim();
      const base = t(
        "未完成通行密钥验证（请确认手机端 Bitwarden 已同步最新保险库且未取消）",
        "Passkey verification did not complete (ensure Bitwarden mobile vault is synced)",
      );
      error.value = detail ? `${base}: ${detail}` : base;
    } else {
      error.value = e?.message ?? String(e);
    }
    void prefetchPasskeyChallenge();
  } finally {
    passkeyLoading.value = false;
  }
}

async function doLogin() {
  const captchaComplete = captchaProvider.value === "turnstile"
    ? Boolean(captchaToken.value)
    : Boolean(captchaId.value && captchaOption.value !== null);
  if (!captchaComplete) {
    error.value = t("请先完成安全验证", "Complete the security check first");
    return;
  }
  loading.value = true;
  error.value = "";
  try {
    await login(username.value.trim(), password.value, captchaId.value, Number(captchaOption.value ?? 0), totpCode.value.trim(), captchaToken.value);
    await navigateAfterLogin();
  } catch (e: any) {
    error.value = e?.message ?? String(e);
    const raw = String(e?.body ?? "").trim();
    if (raw.includes("totp_required")) {
      showTotpInput.value = true;
      await loadCaptcha();
      return;
    }
    if (raw.includes("totp_invalid")) {
      showTotpInput.value = true;
      totpCode.value = "";
      await loadCaptcha();
      return;
    }
    await loadCaptcha();
  } finally {
    loading.value = false;
  }
}

watch(username, () => {
  showTotpInput.value = false;
  totpCode.value = "";
});

onMounted(() => {
  loadCaptcha();
  void prefetchPasskeyChallenge();
  void startConditionalPasskey();
});

onBeforeUnmount(() => {
  stopConditionalPasskey();
});
</script>

<style scoped>
.login-shell {
  position: relative;
  min-height: 100vh;
  padding: 28px;
  display: grid;
  place-items: center;
  overflow: hidden;
  background: linear-gradient(130deg, #073b4c 0%, #0f766e 45%, #d9f99d 100%);
}
.aurora {
  position: absolute;
  border-radius: 999px;
  opacity: 0.62;
  pointer-events: none;
}
.aurora-a {
  width: 360px;
  height: 360px;
  left: -80px;
  top: -90px;
  background: radial-gradient(circle, rgba(52, 211, 153, .72), rgba(52, 211, 153, .2) 52%, transparent 72%);
}
.aurora-b {
  width: 420px;
  height: 420px;
  right: -110px;
  bottom: -130px;
  background: radial-gradient(circle, rgba(245, 158, 11, .68), rgba(245, 158, 11, .16) 54%, transparent 73%);
}
.login-layout {
  position: relative;
  z-index: 1;
  width: min(1100px, 96vw);
  display: grid;
  grid-template-columns: 1.05fr 0.95fr;
  gap: 20px;
}
.intro {
  padding: 42px 34px;
  border-radius: 24px;
  background: linear-gradient(145deg, rgba(255, 255, 255, .22), rgba(255, 255, 255, .1));
  border: 1px solid rgba(255, 255, 255, 0.28);
  color: #f8fafc;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, .34);
}
.intro-badge {
  display: inline-block;
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.8px;
  padding: 6px 10px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.2);
}
.lang-switch-wrap {
  display: flex;
  justify-content: flex-end;
}
.lang-switch {
  color: #f8fafc;
}
.intro h1 {
  margin: 20px 0 8px;
  font-size: 44px;
  line-height: 1.14;
}
.intro p {
  margin: 0;
  font-size: 19px;
  line-height: 1.6;
  opacity: 0.95;
}
.panel {
  padding: 28px 24px 22px;
  border-radius: 24px;
  background: linear-gradient(145deg, rgba(255, 255, 255, .98), rgba(241, 248, 247, .95));
  box-shadow: 0 20px 50px rgba(2, 6, 23, 0.22);
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  color: #0f172a;
  margin-bottom: 12px;
}
.brand h2 {
  margin: 0;
  font-size: 28px;
}
.brand p {
  margin: 3px 0 0;
  color: #475569;
  font-size: 15px;
}
.mb {
  margin-bottom: 12px;
}
.login-form :deep(.el-form-item__label) {
  font-size: 15px;
  font-weight: 700;
}
.captcha-wrap {
  width: 100%;
  padding: 14px;
  border-radius: 16px;
  background: #f8fafc;
  border: 1px solid #dbe7f3;
}
.captcha-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
}
.captcha-title {
  color: #0f172a;
  font-size: 14px;
  line-height: 1.6;
  font-weight: 700;
}
.captcha-options {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.captcha-options :deep(.el-radio-button__inner) {
  min-width: 60px;
}
.captcha-tip {
  margin-top: 10px;
  font-size: 12px;
  color: #475569;
}
.login-btn {
  width: 100%;
  margin-top: 8px;
  height: 48px;
  font-size: 17px;
  font-weight: 700;
}
.passkey-login-btn {
  width: 100%;
  margin-left: 0 !important;
  margin-top: 10px;
  height: 44px;
  font-size: 15px;
  font-weight: 600;
}
.actions {
  margin-top: 14px;
  display: flex;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.actions a {
  color: #0f766e;
  text-decoration: none;
  font-weight: 700;
  font-size: 14px;
}
.actions a:hover {
  text-decoration: underline;
}
.mobile-login-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 14px;
}
.mobile-brand-pill {
  display: inline-flex;
  align-items: center;
  padding: 5px 10px;
  border-radius: 999px;
  background: #eff6ff;
  color: #1d4ed8;
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.06em;
}
.mobile-lang-toggle {
  min-width: 38px;
  height: 32px;
  padding: 0 10px;
  border: 1px solid #dbe3ef;
  border-radius: 8px;
  background: #f8fafc;
  color: #334155;
  font-size: 12.5px;
  font-weight: 700;
  cursor: pointer;
}
.login-shell.is-mobile-login {
  min-height: 100dvh;
  padding: calc(16px + env(safe-area-inset-top, 0px)) 14px calc(20px + env(safe-area-inset-bottom, 0px));
  display: flex;
  align-items: center;
  justify-content: center;
  background: #f3f6fb;
}
.login-shell.is-mobile-login .login-layout {
  width: 100%;
  max-width: 440px;
  grid-template-columns: 1fr;
  gap: 0;
}
.login-shell.is-mobile-login .panel {
  padding: 20px 18px 18px;
  border-radius: 18px;
  border: 1px solid #e2e8f0;
  background: #ffffff;
  box-shadow: 0 4px 16px rgba(15, 23, 42, 0.06);
}
.login-shell.is-mobile-login .brand h2 {
  font-size: 22px;
}
.login-shell.is-mobile-login .brand p {
  font-size: 13px;
}
.login-shell.is-mobile-login .captcha-head {
  flex-direction: row;
  align-items: center;
}
.login-shell.is-mobile-login .captcha-options {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  width: 100%;
}
.login-shell.is-mobile-login .captcha-options :deep(.el-radio-button) {
  width: 100%;
}
.login-shell.is-mobile-login .captcha-options :deep(.el-radio-button__inner) {
  width: 100%;
  min-width: 0;
  height: 42px;
  line-height: 22px;
  border-radius: 10px !important;
  border: 1px solid #cbd5e1 !important;
  box-shadow: none !important;
}
@media (max-width: 920px) {
  .login-layout {
    grid-template-columns: 1fr;
  }
  .intro {
    padding: 26px 20px;
  }
  .intro h1 {
    font-size: 34px;
  }
  .intro p {
    font-size: 17px;
  }
}
</style>

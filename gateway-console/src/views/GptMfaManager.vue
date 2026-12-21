<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CopyDocument, Delete, Key, Plus, Refresh, Search, View } from '@element-plus/icons-vue'
import {
  ApiError,
  api,
  consoleSession,
  type CodexJobSnapshot,
  type CodexTOTPPreview,
  type GPTVaultAccount,
  type GPTVaultSecret
} from '../api/client'
import type { AccountProxy } from '../api/types'
import CodexRemoteScreen from '../components/CodexRemoteScreen.vue'
import { usePersistedRef } from '../utils/prefs'

const accounts = ref<GPTVaultAccount[]>([])
const proxies = ref<AccountProxy[]>([])
const selectedProxyId = usePersistedRef<number>('codex.proxy_id', 0, (v): v is number => typeof v === 'number' && v >= 0)
const search = ref('')
const loading = ref(false)
const remaining = ref(30)
const headlessOnly = computed(() => Boolean(consoleSession?.value?.browser_headless_only))
let countdownTimer: ReturnType<typeof setInterval> | null = null
let unmounted = false
let accountsReqSeq = 0

// Instant 2FA code lookup bar (no email required: paste any Base32 / 2fa.live URL / otpauth URI)
const quickSecret = ref('')
const quickLoading = ref(false)
const quickResult = ref<CodexTOTPPreview>()

async function fetchQuickTOTP(silent = false) {
  const raw = quickSecret.value.trim()
  if (!raw) {
    if (!silent) ElMessage.warning('请先粘贴 2FA 密钥或 https://2fa.live/tok/... 链接')
    return
  }
  if (!silent) quickLoading.value = true
  try {
    const res = await api.previewCodexTOTP(raw)
    if (unmounted) return
    quickResult.value = res
    remaining.value = res.remaining_seconds || remaining.value
  } catch (e) {
    if (!unmounted && !silent) {
      quickResult.value = undefined
      ElMessage.error((e as Error).message)
    }
  } finally {
    if (!silent) quickLoading.value = false
  }
}

function saveQuickToCard() {
  if (!quickResult.value?.secret) return
  addTab.value = 'single'
  addForm.value = { email: '', totp_secret: quickResult.value.secret, password: '', note: '' }
  addDialog.value = true
}

// Filtered authenticator cards
const filteredAccounts = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return accounts.value
  return accounts.value.filter(
    item => item.email.toLowerCase().includes(q) || (item.note || '').toLowerCase().includes(q)
  )
})

// Ring countdown geometry (Google Authenticator style 30s pie/ring)
const RING_RADIUS = 15
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS
const ringDashOffset = computed(() => {
  const ratio = Math.max(0, Math.min(1, remaining.value / 30))
  return RING_CIRCUMFERENCE * (1 - ratio)
})
const countdownUrgent = computed(() => remaining.value <= 5)

// Add 2FA modal (supports single form OR smart paste with https://2fa.live/tok/... stripping)
const addDialog = ref(false)
const addTab = usePersistedRef<'single' | 'paste'>('gpt2fa.add_tab', 'single', (v): v is 'single' | 'paste' => v === 'single' || v === 'paste')
const addForm = ref({ email: '', totp_secret: '', password: '', note: '' })
const pasteText = ref('')
const saving = ref(false)
const previewing = ref(false)
const parsePreview = ref<{ accounts: { email: string; has_password: boolean; has_2fa: boolean; totp_secret: string }[]; skipped: number; issues: string[] }>()
let previewSeq = 0

watch(pasteText, () => {
  previewSeq++
  previewing.value = false
  parsePreview.value = undefined
})

watch(addDialog, open => {
  if (!open) {
    addForm.value = { email: '', totp_secret: '', password: '', note: '' }
    pasteText.value = ''
    parsePreview.value = undefined
    previewSeq++
    previewing.value = false
  }
})

// Optional password prompt modal (only shown when rotating a 2FA-only entry without stored password)
const rotatePwdDialog = ref(false)
const rotatePwdTarget = ref<GPTVaultAccount>()
const rotatePwdInput = ref('')

function formatProxyLabel(p: AccountProxy): string {
  const host = p.host.includes(':') ? `[${p.host}]` : p.host
  return `${p.name}（${p.protocol}://${host}:${p.port}）`
}

async function loadProxies() {
  try {
    proxies.value = (await api.proxies()).data
    if (selectedProxyId.value > 0 && !proxies.value.some(p => p.id === selectedProxyId.value)) {
      selectedProxyId.value = 0
    }
  } catch {
    // Non-fatal.
  }
}

// QR / detail modal
const secretDialog = ref(false)
const secretData = ref<GPTVaultSecret>()
const secretLoading = ref(false)
const secretRefreshError = ref('')
let secretReqSeq = 0
let secretAccountId: number | null = null
let secretRefreshing = false

watch(secretDialog, open => {
  if (!open) {
    secretReqSeq++
    secretAccountId = null
    secretRefreshing = false
    secretRefreshError.value = ''
    secretData.value = undefined
    secretLoading.value = false
  }
})

// Active 2FA rotation job state
const activeJob = ref<CodexJobSnapshot>()
const actionBusyId = ref<number | null>(null)
const manualCode = ref('')
const submittingCode = ref(false)
const pollError = ref('')
let clearingJobId: string | null = null
let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollEpoch = 0
let pollFailCount = 0
let jobLaunchSeq = 0

const jobActive = computed(() =>
  activeJob.value != null &&
  ['running', 'waiting_human', 'waiting_email_code'].includes(activeJob.value.status)
)

const statusLabels: Record<string, string> = {
  pending: '排队中',
  running: '更换中',
  waiting_human: '等待人机验证',
  waiting_email_code: '等待邮箱验证码',
  completed: '已完成',
  success: '成功',
  failed: '失败',
  cancelled: '已取消'
}

const statusTagType = (status: string): 'success' | 'warning' | 'danger' | 'info' | 'primary' => {
  switch (status) {
    case 'completed':
    case 'success':
      return 'success'
    case 'waiting_human':
    case 'waiting_email_code':
      return 'warning'
    case 'failed':
      return 'danger'
    case 'running':
      return 'primary'
    default:
      return 'info'
  }
}

function formatCode(code: string): string {
  const clean = (code || '').trim()
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`
  return clean || '--- ---'
}

async function loadAccounts() {
  const seq = ++accountsReqSeq
  loading.value = true
  try {
    const res = await api.gptVaultAccounts()
    if (unmounted || seq !== accountsReqSeq) return
    accounts.value = res.data
    remaining.value = res.remaining_seconds || 30
  } catch (e) {
    if (!unmounted && seq === accountsReqSeq) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    if (seq === accountsReqSeq) {
      loading.value = false
    }
  }
}

async function previewPaste() {
  if (!pasteText.value.trim() || previewing.value) return
  const seq = ++previewSeq
  previewing.value = true
  try {
    const res = await api.parseCodexAccounts(pasteText.value)
    if (unmounted || seq !== previewSeq) return
    parsePreview.value = res
  } catch (e) {
    if (!unmounted && seq === previewSeq) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    if (seq === previewSeq) {
      previewing.value = false
    }
  }
}

async function submitAdd() {
  if (saving.value) return
  if (addTab.value === 'single') {
    const email = addForm.value.email.trim()
    const totp = addForm.value.totp_secret.trim()
    const pwd = addForm.value.password
    if (!email) {
      ElMessage.warning('请输入账号邮箱')
      return
    }
    if (!totp && !pwd) {
      ElMessage.warning('请至少填写 2FA 密钥或登录密码')
      return
    }
    saving.value = true
    try {
      await api.saveGPTVaultAccounts({
        accounts: [{ email, totp_secret: totp, password: pwd, note: addForm.value.note.trim() }]
      })
      if (unmounted) return
      addDialog.value = false
      ElMessage.success('已添加到 2FA 管理')
      await loadAccounts()
    } catch (e) {
      if (!unmounted) ElMessage.error((e as Error).message)
    } finally {
      saving.value = false
    }
    return
  }

  const submittedText = pasteText.value
  if (!submittedText.trim()) {
    ElMessage.warning('请粘贴账号与 2FA 文本')
    return
  }
  saving.value = true
  try {
    const res = await api.saveGPTVaultAccounts({ raw_text: submittedText })
    if (unmounted) return
    if (pasteText.value === submittedText) {
      previewSeq++
      previewing.value = false
      pasteText.value = ''
      parsePreview.value = undefined
    }
    addDialog.value = false
    ElMessage.success(`已添加 ${res.saved} 个 2FA 条目${res.skipped > 0 ? `（忽略 ${res.skipped} 行无关信息或重复项）` : ''}`)
    await loadAccounts()
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function openSecret(row: GPTVaultAccount) {
  const seq = ++secretReqSeq
  secretAccountId = row.id
  secretRefreshing = false
  secretRefreshError.value = ''
  secretDialog.value = true
  secretData.value = undefined
  secretLoading.value = true
  try {
    const data = await api.getGPTVaultSecret(row.id)
    if (unmounted || seq !== secretReqSeq || !secretDialog.value || secretAccountId !== row.id) return
    secretData.value = data
  } catch (e) {
    if (!unmounted && seq === secretReqSeq) {
      ElMessage.error((e as Error).message)
      secretDialog.value = false
    }
  } finally {
    if (seq === secretReqSeq) {
      secretLoading.value = false
    }
  }
}

async function removeAccount(row: GPTVaultAccount) {
  try {
    await ElMessageBox.confirm(`确认从 2FA 管理移除「${row.email}」？不会影响外部账号本身。`, '移除 2FA', { type: 'warning' })
  } catch {
    return
  }
  try {
    await api.deleteGPTVaultAccount(row.id)
    if (unmounted) return
    if (secretAccountId === row.id) {
      secretDialog.value = false
    }
    ElMessage.success('已移除')
    await loadAccounts()
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  }
}

function stopPolling() {
  pollEpoch++
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

function startPolling(jobId: string) {
  if (unmounted) return
  stopPolling()
  const epoch = pollEpoch
  pollFailCount = 0
  pollError.value = ''
  const tick = () => {
    if (unmounted || epoch !== pollEpoch) return
    pollTimer = setTimeout(async () => {
      if (unmounted || epoch !== pollEpoch) return
      try {
        const snap = await api.getCodexJob(jobId)
        if (unmounted || epoch !== pollEpoch || activeJob.value?.id !== jobId) return
        pollFailCount = 0
        pollError.value = ''
        activeJob.value = snap
        if (['running', 'waiting_human', 'waiting_email_code'].includes(snap.status)) {
          tick()
        } else {
          stopPolling()
          void loadAccounts()
        }
      } catch (e) {
        if (unmounted || epoch !== pollEpoch || activeJob.value?.id !== jobId) return
        if (e instanceof ApiError && e.status === 404) {
          stopPolling()
          if (activeJob.value?.id === jobId) {
            activeJob.value = { ...activeJob.value, status: 'failed', prompt: '' }
          }
          pollError.value = '服务端任务已过期或不存在。'
          ElMessage.warning(pollError.value)
          return
        }
        pollFailCount++
        if (pollFailCount <= 3) {
          pollError.value = `轮询任务状态遇到网络波动，正在自动重试（${pollFailCount}/3）...`
          tick()
        } else {
          stopPolling()
          pollError.value = `轮询任务状态连续失败：${(e as Error).message}`
          ElMessage.error(pollError.value)
        }
      }
    }, 1200)
  }
  tick()
}

function resumePolling() {
  if (!activeJob.value || unmounted) return
  startPolling(activeJob.value.id)
}

async function triggerRotate(row: GPTVaultAccount) {
  if (actionBusyId.value !== null || jobActive.value) return
  if (!row.has_password) {
    rotatePwdTarget.value = row
    rotatePwdInput.value = ''
    rotatePwdDialog.value = true
    return
  }
  try {
    await ElMessageBox.confirm(
      `确认立即为「${row.email}」更换新的 2FA？网关将自动登录解绑旧 2FA、生成并校验新 2FA，完成后自动更新此卡片的密钥和验证码。`,
      '更换新的 2FA',
      { confirmButtonText: '开始更换', cancelButtonText: '取消', type: 'warning' }
    )
  } catch {
    return
  }
  await executeRotate(row, '')
}

async function confirmRotateWithPassword() {
  const row = rotatePwdTarget.value
  const pwd = rotatePwdInput.value
  if (!row || !pwd) {
    ElMessage.warning('请输入该 GPT 账号的登录密码')
    return
  }
  rotatePwdDialog.value = false
  rotatePwdInput.value = ''
  await executeRotate(row, pwd)
}

async function executeRotate(row: GPTVaultAccount, password: string) {
  if (actionBusyId.value !== null || jobActive.value) return
  const seq = ++jobLaunchSeq
  actionBusyId.value = row.id
  try {
    const snap = await api.rotateGPTVaultAccount(row.id, {
      password: password || undefined,
      also_extract: false,
      include_sensitive: false,
      headless: headlessOnly.value,
      proxy_id: selectedProxyId.value > 0 ? selectedProxyId.value : 0,
      pool_group_id: 0,
      auto_add_to_gateway: false
    })
    if (unmounted || seq !== jobLaunchSeq) return
    activeJob.value = snap
    manualCode.value = ''
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success(`已开始为 ${row.email} 更换新的 2FA`)
  } catch (e) {
    if (!unmounted && seq === jobLaunchSeq) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    if (actionBusyId.value === row.id) {
      actionBusyId.value = null
    }
  }
}

async function sendInteractiveCode() {
  if (!activeJob.value || !manualCode.value.trim() || submittingCode.value) return
  submittingCode.value = true
  try {
    await api.submitCodexJobInput(activeJob.value.id, manualCode.value.trim())
    if (unmounted) return
    manualCode.value = ''
    ElMessage.success('验证码已提交')
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  } finally {
    submittingCode.value = false
  }
}

async function cancelJob() {
  if (!activeJob.value) return
  try {
    await api.cancelCodexJob(activeJob.value.id)
    if (!unmounted) ElMessage.info('已发送取消指令')
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  }
}

async function clearJob() {
  if (!activeJob.value) return
  const id = activeJob.value.id
  if (clearingJobId === id) return
  clearingJobId = id
  stopPolling()
  try {
    await api.clearCodexJob(id)
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 404)) {
      if (!unmounted && activeJob.value?.id === id) {
        ElMessage.error(`关闭任务失败，请重试：${(e as Error).message}`)
      }
      return
    }
  } finally {
    if (clearingJobId === id) clearingJobId = null
  }
  if (unmounted || activeJob.value?.id !== id) return
  activeJob.value = undefined
  pollError.value = ''
}

async function copyText(text: string, label: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(`${label}已复制`)
  } catch {
    ElMessage.warning('无法访问剪贴板，请手动复制')
  }
}

onMounted(() => {
  void loadAccounts()
  void loadProxies()
  countdownTimer = setInterval(() => {
    if (unmounted) return
    if (remaining.value > 1) {
      remaining.value--
    } else {
      remaining.value = 30
      void loadAccounts()
      if (quickResult.value && quickSecret.value.trim()) {
        void fetchQuickTOTP(true)
      }
      if (secretDialog.value && secretAccountId !== null && !secretRefreshing) {
        const id = secretAccountId
        const seq = secretReqSeq
        secretRefreshing = true
        void api.getGPTVaultSecret(id).then(data => {
          if (unmounted || seq !== secretReqSeq || !secretDialog.value || secretAccountId !== id) return
          secretData.value = data
          secretRefreshError.value = ''
        }).catch(e => {
          if (unmounted || seq !== secretReqSeq || !secretDialog.value || secretAccountId !== id) return
          secretRefreshError.value = `动态码刷新失败：${(e as Error).message}`
        }).finally(() => {
          if (secretAccountId === id || !secretDialog.value) secretRefreshing = false
        })
      }
    }
  }, 1000)
})

onUnmounted(() => {
  unmounted = true
  secretReqSeq++
  secretRefreshing = false
  accountsReqSeq++
  previewSeq++
  stopPolling()
  secretData.value = undefined
  if (countdownTimer !== null) {
    clearInterval(countdownTimer)
    countdownTimer = null
  }
})
</script>

<template>
  <section class="workspace-page" aria-labelledby="gpt-2fa-heading">
    <div class="page-heading">
      <div>
        <h1 id="gpt-2fa-heading">GPT 2FA 管理</h1>
        <p>实时查看每个 GPT 账号的 2FA 密钥与 6 位动态验证码，点击卡片按钮即可一键更换新的 2FA。</p>
      </div>
      <div class="header-actions">
        <el-button type="primary" :icon="Plus" @click="addDialog = true">添加 2FA</el-button>
        <el-button :icon="Refresh" :loading="loading" @click="loadAccounts">刷新</el-button>
      </div>
    </div>

    <!-- Instant 2FA Code Lookup Bar (paste any 2FA secret directly to get live 6-digit code) -->
    <section class="console-card quick-totp-card">
      <div class="quick-totp-row">
        <el-input
          v-model="quickSecret"
          placeholder="直接粘贴 2FA 密钥（支持纯 Base32、https://2fa.live/tok/... 或 otpauth://）立刻获取 6 位验证码"
          aria-label="快捷输入 2FA 密钥"
          clearable
          autocomplete="off"
          @keyup.enter="fetchQuickTOTP(false)"
          @clear="quickResult = undefined"
        />
        <el-button type="primary" :icon="Key" :loading="quickLoading" @click="fetchQuickTOTP(false)">获取验证码</el-button>
      </div>
      <div v-if="quickResult" class="quick-totp-result">
        <button
          type="button"
          class="otp-button"
          title="点击复制 6 位验证码"
          @click="copyText(quickResult.code, '验证码')"
        >
          <span class="otp-digits" :class="{ urgent: countdownUrgent }">{{ formatCode(quickResult.code) }}</span>
          <span class="otp-copy-hint">点击复制 · {{ remaining }}s</span>
        </button>
        <div class="quick-totp-meta">
          <code class="secret-value">{{ quickResult.secret }}</code>
          <div class="header-actions">
            <el-button size="small" :icon="CopyDocument" @click="copyText(quickResult.code, '验证码')">复制验证码</el-button>
            <el-button size="small" :icon="CopyDocument" @click="copyText(quickResult.secret, '2FA 密钥')">复制密钥</el-button>
            <el-button size="small" type="primary" plain :icon="Plus" @click="saveQuickToCard">保存到卡片</el-button>
          </div>
        </div>
      </div>
    </section>

    <!-- Active 2FA Rotation Progress Banner (only visible while rotating or right after rotation) -->
    <section v-if="activeJob" class="console-card job-card" aria-live="polite">
      <div class="job-head">
        <div class="job-title">
          <strong>正在更换新的 2FA</strong>
          <el-tag size="small" :type="statusTagType(activeJob.status)">{{ statusLabels[activeJob.status] || activeJob.status }}</el-tag>
        </div>
        <div class="header-actions">
          <el-button v-if="jobActive" type="danger" plain size="small" @click="cancelJob">取消</el-button>
          <el-button v-else size="small" @click="clearJob">关闭</el-button>
        </div>
      </div>

      <el-alert v-if="pollError" type="warning" show-icon :closable="false" style="margin-bottom: 10px">
        <template #title>
          <div class="header-actions">
            <span>{{ pollError }}</span>
            <el-button v-if="jobActive" size="small" type="primary" plain @click="resumePolling">恢复轮询</el-button>
          </div>
        </template>
      </el-alert>

      <el-alert v-if="activeJob.status === 'waiting_human'" type="warning" show-icon :closable="false" :title="activeJob.prompt || '请在下方远程浏览器画面中完成人机验证'" style="margin-bottom: 10px" />
      <CodexRemoteScreen v-if="activeJob.status === 'waiting_human'" :job-id="activeJob.id" :active="true" />
      <div v-if="activeJob.status === 'waiting_email_code'" style="margin-bottom: 10px">
        <el-alert type="warning" show-icon :closable="false" :title="activeJob.prompt || '请输入邮箱验证码'" />
        <div class="inline-row" style="margin-top: 8px">
          <el-input v-model="manualCode" placeholder="输入 6 位邮箱验证码" maxlength="12" @keyup.enter="sendInteractiveCode" />
          <el-button type="primary" :loading="submittingCode" :disabled="!manualCode.trim()" @click="sendInteractiveCode">提交</el-button>
        </div>
      </div>

      <div v-for="res in activeJob.results" :key="res.email" class="job-row">
        <div class="job-row-meta">
          <strong>{{ res.email }}</strong>
          <el-tag size="small" :type="statusTagType(res.status)">{{ statusLabels[res.status] || res.status }}</el-tag>
          <span class="dim">{{ res.step }}</span>
          <span v-if="res.message" class="dim">· {{ res.message }}</span>
        </div>

        <div
          v-if="res.new_totp_secret"
          :class="['new-2fa-banner', { 'new-2fa-banner-warn': res.vault_saved === false }]"
        >
          <div class="new-2fa-text">
            <div class="new-2fa-heading">
              <strong v-if="res.vault_saved === false">新 2FA 已生效但回写失败（请立即复制备份）</strong>
              <strong v-else>新 2FA 已生效并自动更新到下方卡片</strong>
            </div>
            <div class="secret-line">
              <code>{{ res.new_totp_secret }}</code>
              <el-tag v-if="res.new_totp_code" type="success" size="large" style="font-family: ui-monospace, monospace; font-size: 16px; letter-spacing: 2px; cursor: pointer" title="点击复制新 6 位验证码" @click="copyText(res.new_totp_code || '', '新 6 位验证码')">
                {{ formatCode(res.new_totp_code) }}
              </el-tag>
              <el-button size="small" :icon="CopyDocument" @click="copyText(res.new_totp_secret || '', '新 2FA 密钥')">复制新密钥</el-button>
            </div>
            <div v-if="res.recovery_code" class="secret-line" style="margin-top: 6px">
              <span class="dim">恢复码：</span>
              <code>{{ res.recovery_code }}</code>
              <el-button size="small" :icon="CopyDocument" @click="copyText(res.recovery_code || '', '恢复码')">复制恢复码</el-button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Search, Proxy & Global Countdown Bar -->
    <div v-if="accounts.length > 0" class="filter-bar">
      <div class="header-actions" style="flex: 1 1 320px">
        <el-input
          v-model="search"
          :prefix-icon="Search"
          placeholder="搜索 GPT 邮箱或备注..."
          aria-label="搜索 2FA 账号"
          clearable
          class="search-input"
        />
        <el-select
          v-if="proxies.length > 0"
          v-model="selectedProxyId"
          aria-label="换绑出站代理"
          placeholder="换绑出站代理"
          style="width: min(260px, 100%)"
        >
          <el-option :value="0" label="换绑代理：直连" />
          <el-option v-for="p in proxies" :key="p.id" :value="p.id" :label="formatProxyLabel(p)" />
        </el-select>
      </div>
      <div class="countdown-pill" :class="{ urgent: countdownUrgent }">
        <span>共 {{ filteredAccounts.length }} 个 2FA</span>
        <span class="sep">·</span>
        <span>{{ remaining }}s 后刷新验证码</span>
      </div>
    </div>

    <!-- Google Authenticator Rectangular Card Grid -->
    <div v-loading="loading" class="auth-grid-wrap">
      <div v-if="filteredAccounts.length === 0 && !loading" class="console-card empty-box">
        <p class="empty-title">{{ accounts.length === 0 ? '暂无 2FA 账号' : '没有匹配的账号' }}</p>
        <p class="dim">
          {{ accounts.length === 0 ? '在「GPT 账号工具」导入或换绑的账号会自动出现在这里，也可以点击右上角「添加 2FA」手动录入。' : '请更换关键词重试。' }}
        </p>
        <el-button v-if="accounts.length === 0" type="primary" :icon="Plus" @click="addDialog = true">添加 2FA</el-button>
      </div>

      <div v-else class="auth-grid">
        <article v-for="item in filteredAccounts" :key="item.id" class="auth-card">
          <header class="auth-card-head">
            <div class="auth-identity">
              <strong class="auth-email" :title="item.email">{{ item.email }}</strong>
              <span v-if="item.note" class="auth-note">{{ item.note }}</span>
            </div>
            <div class="auth-icon-actions">
              <el-button text circle size="small" :icon="View" title="查看二维码与恢复码" aria-label="查看二维码" @click="openSecret(item)" />
              <el-button text circle size="small" type="danger" :icon="Delete" title="移除 2FA" aria-label="移除 2FA" @click="removeAccount(item)" />
            </div>
          </header>

          <!-- Authenticator OTP Row -->
          <div class="auth-otp-row">
            <button
              v-if="item.has_2fa && item.current_code"
              type="button"
              class="otp-button"
              title="点击复制 6 位验证码"
              @click="copyText(item.current_code, '验证码')"
            >
              <span class="otp-digits" :class="{ urgent: countdownUrgent }">{{ formatCode(item.current_code) }}</span>
              <span class="otp-copy-hint">点击复制</span>
            </button>
            <div v-else class="otp-empty">未绑定 2FA</div>

            <div v-if="item.has_2fa && item.current_code" class="ring-timer" :class="{ urgent: countdownUrgent }" :title="`剩余 ${remaining} 秒`">
              <svg viewBox="0 0 36 36" width="38" height="38" aria-hidden="true">
                <circle class="ring-track" cx="18" cy="18" :r="RING_RADIUS" />
                <circle
                  class="ring-progress"
                  cx="18"
                  cy="18"
                  :r="RING_RADIUS"
                  :stroke-dasharray="RING_CIRCUMFERENCE"
                  :stroke-dashoffset="ringDashOffset"
                />
              </svg>
              <span class="ring-seconds">{{ remaining }}</span>
            </div>
          </div>

          <!-- 2FA Secret Row -->
          <div class="auth-secret-box">
            <span class="secret-tag">2FA</span>
            <code v-if="item.totp_secret" class="secret-value" :title="item.totp_secret">{{ item.totp_secret }}</code>
            <span v-else class="dim" style="flex: 1">尚未设置密钥</span>
            <el-button
              v-if="item.totp_secret"
              link
              type="primary"
              size="small"
              :icon="CopyDocument"
              aria-label="复制 2FA 密钥"
              @click="copyText(item.totp_secret, '2FA 密钥')"
            >复制</el-button>
          </div>

          <!-- Rotate 2FA Footer -->
          <footer class="auth-card-foot">
            <el-button
              type="primary"
              plain
              size="small"
              class="rotate-btn"
              :icon="Key"
              :loading="actionBusyId === item.id"
              :disabled="jobActive || actionBusyId !== null"
              @click="triggerRotate(item)"
            >{{ item.has_2fa ? '更换新的 2FA' : '绑定新的 2FA' }}</el-button>
          </footer>
        </article>
      </div>
    </div>

    <!-- Add 2FA Dialog -->
    <el-dialog v-model="addDialog" title="添加 GPT 2FA" width="min(520px, 94vw)" destroy-on-close>
      <el-tabs v-model="addTab">
        <el-tab-pane label="单个添加" name="single">
          <el-form label-position="top" @submit.prevent="submitAdd">
            <el-form-item label="GPT 邮箱" required>
              <el-input v-model="addForm.email" placeholder="user@example.com" autocomplete="off" />
            </el-form-item>
            <el-form-item label="2FA 密钥（支持 Base32、otpauth:// 或 https://2fa.live/tok/... 自动去网址）" required>
              <el-input v-model="addForm.totp_secret" placeholder="例如 JBSWY3DPEHPK3PXP 或 https://2fa.live/tok/JBSWY3DPEHPK3PXP" autocomplete="off" />
            </el-form-item>
            <el-form-item label="GPT 密码（可选，填了以后可直接点一下更换新 2FA）">
              <el-input v-model="addForm.password" type="password" show-password autocomplete="new-password" placeholder="可选，AES-256-GCM 加密保存" />
            </el-form-item>
            <el-form-item label="备注（可选）">
              <el-input v-model="addForm.note" placeholder="例如 主号 / Plus" maxlength="64" />
            </el-form-item>
          </el-form>
        </el-tab-pane>

        <el-tab-pane label="批量粘贴" name="paste">
          <p class="dim" style="margin: 0 0 8px">
            直接粘贴整段文本，例如 <code>user@example.com----密码----https://2fa.live/tok/JBSWY3DPEHPK3PXP</code>，自动忽略网址与无关文字。
          </p>
          <el-input
            v-model="pasteText"
            type="textarea"
            :rows="5"
            aria-label="智能粘贴 GPT 2FA"
            autocomplete="off"
            spellcheck="false"
            placeholder="粘贴一行或多行账号文本..."
          />
          <div style="margin-top: 8px">
            <el-button size="small" :loading="previewing" :disabled="!pasteText.trim()" @click="previewPaste">预览识别结果</el-button>
          </div>
          <div v-if="parsePreview" style="margin-top: 10px">
            <p class="dim" style="margin: 0 0 6px">已识别 {{ parsePreview.accounts.length }} 个，忽略 {{ parsePreview.skipped }} 行。</p>
            <el-table v-if="parsePreview.accounts.length" :data="parsePreview.accounts" size="small" style="margin-bottom: 8px">
              <el-table-column prop="email" label="邮箱" min-width="180" show-overflow-tooltip />
              <el-table-column label="密码" width="70">
                <template #default="{ row }">{{ row.has_password ? '已识别' : '无' }}</template>
              </el-table-column>
              <el-table-column prop="totp_secret" label="2FA 密钥" min-width="120" show-overflow-tooltip />
            </el-table>
            <el-alert v-if="parsePreview.issues?.length" type="warning" :closable="false" :title="parsePreview.issues.join('；')" />
          </div>
        </el-tab-pane>
      </el-tabs>
      <template #footer>
        <el-button @click="addDialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitAdd">保存</el-button>
      </template>
    </el-dialog>

    <!-- Password Prompt Dialog (only if rotating an entry without saved password) -->
    <el-dialog v-model="rotatePwdDialog" title="输入密码以更换 2FA" width="min(420px, 94vw)" destroy-on-close>
      <p class="dim" style="margin-top: 0">
        账号 <strong>{{ rotatePwdTarget?.email }}</strong> 尚未保存登录密码，输入密码后网关将自动完成 2FA 更换并加密保存。
      </p>
      <el-input
        v-model="rotatePwdInput"
        type="password"
        show-password
        autocomplete="new-password"
        placeholder="输入 GPT 登录密码"
        @keyup.enter="confirmRotateWithPassword"
      />
      <template #footer>
        <el-button @click="rotatePwdDialog = false">取消</el-button>
        <el-button type="primary" :disabled="!rotatePwdInput" @click="confirmRotateWithPassword">开始更换 2FA</el-button>
      </template>
    </el-dialog>

    <!-- QR & Recovery Code Detail Dialog -->
    <el-dialog v-model="secretDialog" title="2FA 二维码与详情" width="min(460px, 94vw)" destroy-on-close>
      <div v-loading="secretLoading">
        <template v-if="secretData">
          <p style="margin-top: 0"><strong>账号：</strong>{{ secretData.email }}</p>
          <template v-if="secretData.totp_secret">
            <p>
              <strong>当前验证码：</strong>
              <span class="otp-digits-inline">{{ formatCode(secretData.code || '') }}</span>
              <span class="dim">（剩余 {{ secretData.remaining_seconds }}s）</span>
            </p>
            <el-alert v-if="secretRefreshError" type="warning" :closable="false" :title="secretRefreshError" style="margin-bottom: 10px" />
            <div class="secret-line" style="margin-bottom: 12px">
              <code>{{ secretData.totp_secret }}</code>
              <el-button size="small" :icon="CopyDocument" @click="copyText(secretData.totp_secret, '2FA 密钥')">复制</el-button>
            </div>
            <img v-if="secretData.qr_data_url" :src="secretData.qr_data_url" width="200" height="200" alt="GPT 2FA 二维码" class="qr-img" style="display:block;margin:10px auto" />
          </template>
          <p v-else class="dim">尚未绑定 2FA，可点击卡片上的「绑定新的 2FA」开启。</p>
          <div v-if="secretData.recovery_code" class="secret-line" style="margin-top: 10px">
            <span class="dim">恢复码：</span>
            <code>{{ secretData.recovery_code }}</code>
            <el-button size="small" :icon="CopyDocument" @click="copyText(secretData.recovery_code, '恢复码')">复制</el-button>
          </div>
        </template>
      </div>
      <template #footer><el-button @click="secretDialog = false">关闭</el-button></template>
    </el-dialog>
  </section>
</template>

<style scoped>
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.inline-row { display: flex; gap: 8px; align-items: center; }

.quick-totp-card {
  padding: 16px 20px;
  margin-bottom: 16px;
}
.quick-totp-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.quick-totp-row :deep(.el-input) {
  flex: 1 1 280px;
}
.quick-totp-result {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--border-subtle);
}
.quick-totp-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.filter-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 0; border-bottom: 0; margin-bottom: 16px; }
.search-input { width: min(320px, 100%); }
.countdown-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 14px;
  border-radius: 999px;
  background: var(--panel);
  border: 1px solid var(--border);
  box-shadow: var(--shadow-xs);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--text-dim);
}
.countdown-pill.urgent { color: var(--err); border-color: color-mix(in srgb, var(--err) 35%, transparent); background: color-mix(in srgb, var(--err) 8%, var(--panel)); }
.countdown-pill .sep { opacity: 0.45; }

.auth-grid-wrap { min-height: 180px; }
.auth-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 16px; }

.auth-card {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 20px 22px;
  border-radius: 16px;
  background: var(--panel);
  border: 1px solid var(--border);
  box-shadow: var(--shadow);
  transition: border-color 0.18s ease, box-shadow 0.18s ease, transform 0.18s ease;
  min-width: 0;
}
.auth-card:hover {
  border-color: color-mix(in srgb, var(--accent) 36%, var(--border));
  box-shadow: var(--shadow-md);
  transform: translateY(-1.5px);
}

.auth-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.auth-identity { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.auth-email { font-size: 15px; font-weight: 650; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.auth-note { display: inline-block; width: fit-content; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11.5px; font-weight: 500; padding: 2px 9px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border-subtle); color: var(--text-dim); }
.auth-icon-actions { display: flex; align-items: center; gap: 2px; flex-shrink: 0; }

.auth-otp-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 4px 0; }
.otp-button {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 6px 10px;
  margin-left: -10px;
  border: 0;
  border-radius: 12px;
  background: transparent;
  cursor: pointer;
  transition: background-color 0.15s ease;
}
.otp-button:hover { background: var(--accent-soft); }
.otp-digits {
  font-family: var(--mono);
  font-size: 32px;
  font-weight: 750;
  line-height: 1.15;
  letter-spacing: 2.5px;
  color: var(--accent);
  font-variant-numeric: tabular-nums;
}
.otp-digits.urgent { color: var(--err); }
.otp-digits-inline {
  font-family: var(--mono);
  font-size: 20px;
  font-weight: 700;
  letter-spacing: 2px;
  color: var(--accent);
}
.otp-copy-hint { font-size: 11.5px; color: var(--text-dim); }
.otp-empty { font-size: 14px; color: var(--text-dim); padding: 10px 0; }

.ring-timer { position: relative; width: 40px; height: 40px; flex-shrink: 0; color: var(--accent); }
.ring-timer.urgent { color: var(--err); }
.ring-timer svg { transform: rotate(-90deg); display: block; }
.ring-track { fill: none; stroke: var(--border); stroke-width: 3.2; }
.ring-progress { fill: none; stroke: currentColor; stroke-width: 3.2; stroke-linecap: round; transition: stroke-dashoffset 0.35s linear; }
.ring-seconds { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 11.5px; font-weight: 700; font-variant-numeric: tabular-nums; }

.auth-secret-box {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 11px;
  border-radius: 10px;
  background: var(--panel-2);
  border: 1px solid var(--border-subtle);
  min-width: 0;
}
.secret-tag {
  font-size: 11px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--accent-soft);
  color: var(--accent);
  flex-shrink: 0;
}
.secret-value {
  flex: 1;
  min-width: 0;
  font-family: var(--mono);
  font-size: 12.5px;
  color: var(--text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.auth-card-foot { padding-top: 2px; }
.rotate-btn { width: 100%; }

.empty-box { padding: 48px 24px; text-align: center; }
.empty-title { font-size: 16px; font-weight: 650; margin: 0 0 6px; }

.job-card { padding: 18px 20px; margin-bottom: 16px; }
.job-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
.job-title { display: flex; align-items: center; gap: 8px; }
.job-row { display: flex; flex-direction: column; gap: 8px; }
.job-row-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 13px; }
.new-2fa-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid color-mix(in srgb, var(--ok) 35%, transparent);
  background: color-mix(in srgb, var(--ok) 7%, var(--panel));
}
.new-2fa-banner-warn {
  border-color: color-mix(in srgb, var(--err) 40%, transparent);
  background: color-mix(in srgb, var(--err) 7%, var(--panel));
}
.new-2fa-text { flex: 1 1 240px; min-width: 0; }
.new-2fa-heading { margin-bottom: 8px; font-size: 14px; }
.secret-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.secret-line code { padding: 4px 9px; border-radius: 7px; background: var(--panel); border: 1px solid var(--border); font-family: var(--mono); font-size: 13px; overflow-wrap: anywhere; }
.qr-img { border-radius: 10px; background: #fff; padding: 8px; border: 1px solid var(--border); }

@media (max-width: 480px) {
  .auth-grid { grid-template-columns: 1fr; }
  .auth-card { padding: 16px; }
  .otp-digits { font-size: 28px; }
}
</style>

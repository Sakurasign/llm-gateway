<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CopyDocument, Delete, Download, Key, Plus, Refresh, View } from '@element-plus/icons-vue'
import {
  ApiError,
  api,
  consoleSession,
  type CodexJobSnapshot,
  type GPTVaultAccount,
  type GPTVaultSecret,
  type SubscriptionPool
} from '../api/client'

const accounts = ref<GPTVaultAccount[]>([])
const pools = ref<SubscriptionPool[]>([])
const codexPools = computed(() => pools.value.filter(p => p.provider === 'codex_subscription'))
const headlessOnly = computed(() => Boolean(consoleSession?.value?.browser_headless_only))
const loading = ref(false)
const remaining = ref(30)
let countdownTimer: ReturnType<typeof setInterval> | null = null
let unmounted = false

// Smart paste box (auto-strips https://2fa.live/tok/ and irrelevant lines/columns)
const pasteText = ref('')
const saving = ref(false)
const previewing = ref(false)
const parsePreview = ref<{ accounts: { email: string; has_password: boolean; has_2fa: boolean; totp_secret: string }[]; skipped: number; issues: string[] }>()
let accountsReqSeq = 0
let previewSeq = 0

watch(pasteText, () => {
  previewSeq++
  previewing.value = false
  parsePreview.value = undefined
})

// Action options for one-click rotate / extract
const actionOpts = ref({
  proxy: '',
  pool_group_id: 0, // 0 = 自动写入默认 Codex 账号池；-1 = 仅导出不写入网关
  also_extract: true,
  include_sensitive: false,
  show_browser: true
})
const exportingQuick = ref(false)
const autoImporting = ref(false)

// Secret / QR viewer dialog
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

// Live rotation / extraction job panel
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

const jobLaunching = computed(() => actionBusyId.value !== null || autoImporting.value)

const jobActive = computed(() =>
  activeJob.value != null &&
  ['running', 'waiting_human', 'waiting_email_code'].includes(activeJob.value.status)
)

const statusLabels: Record<string, string> = {
  pending: '排队中',
  running: '执行中',
  waiting_human: '等待人机验证',
  waiting_email_code: '等待验证码',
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

async function loadPools() {
  try {
    const res = await api.subscriptionPools()
    if (unmounted) return
    pools.value = res.data
  } catch {
    // Non-fatal.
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

async function saveFromPaste() {
  if (!pasteText.value.trim() || saving.value) return
  const submittedText = pasteText.value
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
    ElMessage.success(`已加密保存 ${res.saved} 个 GPT 账号${res.skipped > 0 ? `（已自动忽略 ${res.skipped} 行无关信息或重复项）` : ''}`)
    await loadAccounts()
  } catch (e) {
    if (!unmounted) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    saving.value = false
  }
}

async function saveAndAutoImportFromPaste() {
  if (!pasteText.value.trim() || jobLaunching.value || saving.value || jobActive.value) return
  const submittedText = pasteText.value
  const seq = ++jobLaunchSeq
  autoImporting.value = true
  try {
    const targetPoolId = actionOpts.value.pool_group_id > 0 ? actionOpts.value.pool_group_id : 0
    const autoAddToGateway = actionOpts.value.pool_group_id >= 0
    const snap = await api.createCodexJob({
      mode: 'extract',
      batch_text: submittedText,
      proxy: actionOpts.value.proxy.trim(),
      headless: headlessOnly.value || !actionOpts.value.show_browser,
      include_sensitive: actionOpts.value.include_sensitive,
      keep_session: false,
      save_to_vault: true,
      auto_add_to_gateway: autoAddToGateway,
      pool_group_id: targetPoolId
    })
    if (unmounted) return
    if (pasteText.value === submittedText) {
      previewSeq++
      previewing.value = false
      pasteText.value = ''
      parsePreview.value = undefined
    }
    if (seq !== jobLaunchSeq) return
    activeJob.value = snap
    manualCode.value = ''
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success(
      autoAddToGateway
        ? '已加密保存并启动全自动后台导入网关与生成 Sub2 / Cockpit 配置（无需手动登录）'
        : '已加密保存并启动全自动后台提取 Sub2 / Cockpit 配置（仅导出，不写入网关）'
    )
    void loadAccounts()
  } catch (e) {
    if (!unmounted && seq === jobLaunchSeq) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    autoImporting.value = false
  }
}

async function quickExportStored(fmt: 'sub2api' | 'cockpit') {
  if (exportingQuick.value) return
  exportingQuick.value = true
  try {
    const res = await api.exportCodexAccounts(fmt)
    downloadJson(res.json, fmt === 'sub2api' ? 'sub2api-gpt-accounts.json' : 'cockpit-tools-gpt-accounts.json')
    ElMessage.success(`已导出本网关 ${res.count} 个 GPT 账号的 ${fmt === 'sub2api' ? 'Sub2API' : 'Cockpit Tools'} 配置`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    exportingQuick.value = false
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
    await ElMessageBox.confirm(`确认从 2FA 管理库移除「${row.email}」？此操作不会影响外部 GPT 账号本身。`, '移除账号', { type: 'warning' })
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
    if (!unmounted) {
      ElMessage.error((e as Error).message)
    }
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
          pollError.value = '服务端任务已过期或不存在，请刷新账号列表确认状态。'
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

async function oneClickRotate(row: GPTVaultAccount) {
  if (jobLaunching.value || jobActive.value) return
  const seq = ++jobLaunchSeq
  actionBusyId.value = row.id
  try {
    const targetPoolId = actionOpts.value.pool_group_id > 0 ? actionOpts.value.pool_group_id : 0
    const autoAddToGateway = actionOpts.value.also_extract && actionOpts.value.pool_group_id >= 0
    const snap = await api.rotateGPTVaultAccount(row.id, {
      also_extract: actionOpts.value.also_extract,
      include_sensitive: actionOpts.value.include_sensitive,
      headless: headlessOnly.value || !actionOpts.value.show_browser,
      proxy: actionOpts.value.proxy.trim(),
      pool_group_id: actionOpts.value.also_extract ? targetPoolId : 0,
      auto_add_to_gateway: autoAddToGateway
    })
    if (unmounted || seq !== jobLaunchSeq) return
    activeJob.value = snap
    manualCode.value = ''
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success(`已启动「${row.email}」一键换绑新 2FA`)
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

async function oneClickExtract(row: GPTVaultAccount) {
  if (jobLaunching.value || jobActive.value) return
  const seq = ++jobLaunchSeq
  actionBusyId.value = row.id
  try {
    const targetPoolId = actionOpts.value.pool_group_id > 0 ? actionOpts.value.pool_group_id : 0
    const autoAddToGateway = actionOpts.value.pool_group_id >= 0
    const snap = await api.extractGPTVaultAccount(row.id, {
      include_sensitive: actionOpts.value.include_sensitive,
      headless: headlessOnly.value || !actionOpts.value.show_browser,
      keep_session: true,
      proxy: actionOpts.value.proxy.trim(),
      pool_group_id: targetPoolId,
      auto_add_to_gateway: autoAddToGateway
    })
    if (unmounted || seq !== jobLaunchSeq) return
    activeJob.value = snap
    manualCode.value = ''
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success(
      autoAddToGateway
        ? `已启动「${row.email}」提取配置并加入网关`
        : `已启动「${row.email}」提取 Sub2 / Cockpit 配置（仅导出，不写入网关）`
    )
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
    if (!unmounted) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    submittingCode.value = false
  }
}

async function cancelJob() {
  if (!activeJob.value) return
  try {
    await api.cancelCodexJob(activeJob.value.id)
    if (!unmounted) {
      ElMessage.info('已发送取消指令')
    }
  } catch (e) {
    if (!unmounted) {
      ElMessage.error((e as Error).message)
    }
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
        ElMessage.error(`清除服务端任务失败，请重试：${(e as Error).message}`)
      }
      return
    }
  } finally {
    if (clearingJobId === id) {
      clearingJobId = null
    }
  }
  if (unmounted || activeJob.value?.id !== id) return
  activeJob.value = undefined
  pollError.value = ''
  ElMessage.success('已清除任务结果')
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

function downloadJson(content: string, filename: string) {
  if (!content) return
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

onMounted(() => {
  void loadAccounts()
  void loadPools()
  countdownTimer = setInterval(() => {
    if (remaining.value > 1) {
      remaining.value--
    } else {
      remaining.value = 30
      if (accounts.value.some(a => a.has_2fa)) {
        void loadAccounts()
      }
    }
    if (secretDialog.value && secretData.value && secretData.value.totp_secret) {
      if (secretData.value.remaining_seconds > 1) {
        secretData.value = {
          ...secretData.value,
          remaining_seconds: secretData.value.remaining_seconds - 1
        }
      } else if (secretAccountId !== null && !secretRefreshing) {
        // Keep only a single in-flight refresh per open dialog so slow (>1s) networks still update cleanly (P2-08).
        const refreshId = secretAccountId
        const openSeq = secretReqSeq
        secretRefreshing = true
        void api.getGPTVaultSecret(refreshId).then(fresh => {
          if (!unmounted && openSeq === secretReqSeq && secretDialog.value && secretAccountId === refreshId) {
            secretData.value = fresh
            secretRefreshError.value = ''
          }
        }).catch(() => {
          if (!unmounted && openSeq === secretReqSeq && secretDialog.value && secretAccountId === refreshId) {
            secretRefreshError.value = '动态验证码已过期且自动刷新失败，请点击重新获取'
          }
        }).finally(() => {
          if (openSeq === secretReqSeq) {
            secretRefreshing = false
          }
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
        <p>粘贴 GPT 账号密码与 2FA 即可<strong>全自动后台完成登录并默认添加到本网关</strong>（无需你手动登录），实时查看 6 位动态码，随时点一下导出 Sub2 / Cockpit 配置或一键换绑新 2FA。</p>
      </div>
      <div class="row-actions">
        <el-button type="primary" plain :icon="Download" :loading="exportingQuick" title="导出当前网关全站已授权 Codex 账号的 Sub2API 配置" @click="quickExportStored('sub2api')">导出全站 Sub2API</el-button>
        <el-button type="primary" plain :icon="Download" :loading="exportingQuick" title="导出当前网关全站已授权 Codex 账号的 Cockpit Tools 配置" @click="quickExportStored('cockpit')">导出全站 Cockpit</el-button>
        <el-button :icon="Refresh" :loading="loading" @click="loadAccounts">刷新动态码</el-button>
      </div>
    </div>

    <!-- Smart Paste Add Card -->
    <section class="console-card section-card">
      <h3>智能粘贴添加 GPT 账号</h3>
      <p class="dim">直接粘贴整段文本即可，例如 <code>user@example.com----密码----https://2fa.live/tok/JBSWY3DPEHPK3PXP</code>。系统自动去掉 <code>https://2fa.live/tok/</code> 网址前缀及其他无关文字/列，只提取「邮箱 + 密码 + 2FA 密钥」并加密入库。</p>
      <el-input
        v-model="pasteText"
        type="textarea"
        :rows="4"
        aria-label="智能粘贴 GPT 账号"
        autocomplete="off"
        spellcheck="false"
        placeholder="粘贴一行或多行 GPT 账号信息，自动忽略无关网址与说明文本..."
      />
      <div class="toolbar-row">
        <el-button type="primary" :loading="autoImporting" :disabled="!pasteText.trim() || jobActive || jobLaunching" @click="saveAndAutoImportFromPaste">全自动导入网关并生成 Sub2/Cockpit 配置</el-button>
        <el-button :icon="Plus" :loading="saving" :disabled="!pasteText.trim()" @click="saveFromPaste">仅识别并加密保存到 2FA 库</el-button>
        <el-button :loading="previewing" :disabled="!pasteText.trim()" @click="previewPaste">预览识别结果</el-button>
      </div>
      <div v-if="parsePreview" class="preview-box">
        <p class="dim">已识别 {{ parsePreview.accounts.length }} 个账号，自动忽略 {{ parsePreview.skipped }} 行无关内容。</p>
        <el-alert v-if="parsePreview.issues?.length" type="warning" :closable="false" :title="parsePreview.issues.join('；')" style="margin-bottom: 8px" />
        <el-table v-if="parsePreview.accounts.length" :data="parsePreview.accounts" size="small">
          <el-table-column prop="email" label="识别邮箱" min-width="180" />
          <el-table-column label="密码" width="90"><template #default="{ row }">{{ row.has_password ? '已识别' : '缺失' }}</template></el-table-column>
          <el-table-column label="2FA 密钥（已去网址）" min-width="200">
            <template #default="{ row }"><code>{{ row.totp_secret || '无 2FA' }}</code></template>
          </el-table-column>
        </el-table>
      </div>
    </section>

    <!-- Execution Options -->
    <section class="console-card section-card">
      <div class="opts-grid">
        <el-input v-model="actionOpts.proxy" aria-label="2FA 管理出站代理" placeholder="可选出站代理，如 http://127.0.0.1:7890" autocomplete="off" />
        <el-select v-model="actionOpts.pool_group_id" aria-label="同步导入 Sakura 分组" style="width: 100%">
          <el-option :value="0" label="默认：自动加入 Codex 池" />
          <el-option v-for="pool in codexPools" :key="pool.id" :value="pool.id" :label="`写入分组：${pool.name}`" />
          <el-option :value="-1" label="仅导出，不写入网关" />
        </el-select>
      </div>
      <div class="option-checks">
        <el-checkbox v-model="actionOpts.also_extract">一键换绑 2FA 时同步提取最新 Sub2API / Cockpit Tools 配置</el-checkbox>
        <el-checkbox v-model="actionOpts.include_sensitive">Cockpit Tools 导出附带密码与新 2FA 密钥</el-checkbox>
        <el-checkbox v-model="actionOpts.show_browser" :disabled="headlessOnly">
          {{ headlessOnly ? '无头容器模式（服务端已强制无头 Chromium）' : '显示浏览器窗口（推荐，便于处理人机验证）' }}
        </el-checkbox>
      </div>
    </section>

    <!-- Managed Accounts Table -->
    <section class="console-card section-card">
      <div class="table-head">
        <h3>已托管 GPT 账号（{{ accounts.length }}）</h3>
        <span class="dim">验证码刷新倒计时：<strong>{{ remaining }}s</strong></span>
      </div>
      <el-table v-loading="loading" :data="accounts" empty-text="暂无已保存的 GPT 账号，请在上方粘贴添加">
        <el-table-column prop="email" label="GPT 邮箱" min-width="200" />
        <el-table-column label="实时 6 位 2FA" min-width="175">
          <template #default="{ row }">
            <div v-if="row.has_2fa && row.current_code" class="code-cell">
              <strong class="totp-digits">{{ row.current_code.slice(0, 3) }} {{ row.current_code.slice(3) }}</strong>
              <el-button link type="primary" :icon="CopyDocument" @click="copyText(row.current_code, '2FA 验证码')">复制</el-button>
            </div>
            <span v-else class="dim">未绑定 2FA</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="row.has_2fa ? 'success' : 'info'">{{ row.has_2fa ? '已开启 2FA' : '无 2FA' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="上次换绑" min-width="160">
          <template #default="{ row }">{{ row.last_rotated_at ? new Date(row.last_rotated_at).toLocaleString() : '—' }}</template>
        </el-table-column>
        <el-table-column label="操作" min-width="270">
          <template #default="{ row }">
            <div class="row-actions">
              <el-button type="primary" size="small" :icon="Key" :loading="actionBusyId === row.id" :disabled="jobActive || jobLaunching" @click="oneClickRotate(row)">一键换绑 2FA</el-button>
              <el-button size="small" :icon="View" @click="openSecret(row)">密钥/码</el-button>
              <el-button size="small" :loading="actionBusyId === row.id" :disabled="jobActive || jobLaunching" @click="oneClickExtract(row)">提取配置</el-button>
              <el-button link type="danger" :icon="Delete" @click="removeAccount(row)">删除</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
    </section>

    <!-- Live Job Monitor -->
    <section v-if="activeJob" class="console-card section-card" aria-live="polite">
      <div class="table-head">
        <div class="job-title">
          <h3>当前任务 · {{ activeJob.mode === 'extract' ? '提取配置' : '一键换绑新 2FA' }}</h3>
          <el-tag :type="statusTagType(activeJob.status)">{{ statusLabels[activeJob.status] || activeJob.status }}</el-tag>
        </div>
        <div class="row-actions">
          <el-button v-if="jobActive" type="danger" plain size="small" @click="cancelJob">取消</el-button>
          <el-button v-else :icon="Delete" size="small" @click="clearJob">清除结果</el-button>
        </div>
      </div>

      <el-alert v-if="pollError" type="warning" show-icon :closable="false" style="margin-bottom: 12px">
        <template #title>
          <div class="row-actions">
            <span>{{ pollError }}</span>
            <el-button v-if="jobActive" size="small" type="primary" plain @click="resumePolling">恢复轮询</el-button>
          </div>
        </template>
      </el-alert>

      <el-alert v-if="activeJob.status === 'waiting_human'" type="warning" show-icon :closable="false" :title="activeJob.prompt || '请在浏览器窗口完成人机验证'" style="margin-bottom: 12px" />
      <div v-if="activeJob.status === 'waiting_email_code'" style="margin-bottom: 12px">
        <el-alert type="warning" show-icon :closable="false" :title="activeJob.prompt || '请输入邮箱验证码'" />
        <div class="toolbar-row">
          <el-input v-model="manualCode" placeholder="输入 6 位邮箱验证码" maxlength="12" @keyup.enter="sendInteractiveCode" />
          <el-button type="primary" :loading="submittingCode" :disabled="!manualCode.trim()" @click="sendInteractiveCode">提交验证码</el-button>
        </div>
      </div>

      <el-table :data="activeJob.results" size="small" style="margin-bottom: 14px">
        <el-table-column prop="email" label="GPT 邮箱" min-width="180" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }"><el-tag size="small" :type="statusTagType(row.status)">{{ statusLabels[row.status] || row.status }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="step" label="当前步骤" min-width="150" />
        <el-table-column prop="message" label="说明" min-width="180" show-overflow-tooltip />
      </el-table>

      <div
        v-for="res in activeJob.results.filter(r => r.new_totp_secret)"
        :key="res.email"
        :class="['new-2fa-card', { 'new-2fa-card-warn': res.vault_saved === false }]"
      >
        <div class="new-2fa-info">
          <h4 v-if="res.vault_saved === true">新 GPT 2FA 已生效并自动回写加密库（{{ res.email }}）</h4>
          <h4 v-else-if="res.vault_saved === false">警告：新 GPT 2FA 已在外部生效，但回写加密库失败（{{ res.email }}）</h4>
          <h4 v-else>新 GPT 2FA 已在外部生效（{{ res.email }}）</h4>
          <p v-if="res.vault_saved === false" class="warn-text">
            请立即复制或扫码备份下方新密钥，避免清除任务后丢失！原因：{{ res.vault_error || '数据库写入失败' }}
          </p>
          <div class="secret-line">
            <code>{{ res.new_totp_secret }}</code>
            <el-button size="small" :icon="CopyDocument" @click="copyText(res.new_totp_secret || '', '新 2FA 密钥')">复制密钥</el-button>
          </div>
          <div v-if="res.recovery_code" class="secret-line" style="margin-top: 8px">
            <span>恢复码：</span>
            <code>{{ res.recovery_code }}</code>
            <el-button size="small" :icon="CopyDocument" @click="copyText(res.recovery_code || '', '恢复码')">复制恢复码</el-button>
          </div>
        </div>
        <img v-if="res.qr_data_url" :src="res.qr_data_url" width="160" height="160" alt="新 GPT 2FA 二维码" class="qr-img" />
      </div>

      <div v-if="activeJob.sub2api_json || activeJob.cockpit_json" class="exports-grid">
        <div v-if="activeJob.sub2api_json" class="export-block">
          <div class="table-head">
            <strong>Sub2API 导入配置</strong>
            <div class="row-actions">
              <el-button size="small" type="primary" :icon="CopyDocument" @click="copyText(activeJob.sub2api_json || '', 'Sub2API 配置')">复制</el-button>
              <el-button size="small" :icon="Download" @click="downloadJson(activeJob.sub2api_json || '', 'sub2api-gpt-accounts.json')">下载</el-button>
            </div>
          </div>
          <el-input :model-value="activeJob.sub2api_json" type="textarea" :rows="6" readonly />
        </div>
        <div v-if="activeJob.cockpit_json" class="export-block">
          <div class="table-head">
            <strong>Cockpit Tools 导入配置</strong>
            <div class="row-actions">
              <el-button size="small" type="primary" :icon="CopyDocument" @click="copyText(activeJob.cockpit_json || '', 'Cockpit 配置')">复制</el-button>
              <el-button size="small" :icon="Download" @click="downloadJson(activeJob.cockpit_json || '', 'cockpit-gpt-accounts.json')">下载</el-button>
            </div>
          </div>
          <el-input :model-value="activeJob.cockpit_json" type="textarea" :rows="6" readonly />
        </div>
      </div>

      <details v-if="activeJob.logs.length" style="margin-top: 12px" open>
        <summary>执行日志（{{ activeJob.logs.length }} 条）</summary>
        <pre class="log-pre">{{ activeJob.logs.map(l => `[${l.at}] ${l.message}`).join('\n') }}</pre>
      </details>
    </section>

    <!-- Secret & QR Modal -->
    <el-dialog v-model="secretDialog" title="GPT 2FA 密钥与二维码" width="min(480px, 94vw)" destroy-on-close>
      <div v-loading="secretLoading">
        <template v-if="secretData">
          <p><strong>账号：</strong>{{ secretData.email }}</p>
          <template v-if="secretData.totp_secret">
            <p><strong>当前 6 位验证码：</strong><span class="totp-digits">{{ secretData.code }}</span>（剩余 {{ secretData.remaining_seconds }}s）</p>
            <el-alert v-if="secretRefreshError" type="warning" :closable="false" :title="secretRefreshError" style="margin-bottom: 10px" />
            <div class="secret-line" style="margin-bottom: 12px">
              <code>{{ secretData.totp_secret }}</code>
              <el-button size="small" :icon="CopyDocument" @click="copyText(secretData.totp_secret, '2FA 密钥')">复制</el-button>
            </div>
            <img v-if="secretData.qr_data_url" :src="secretData.qr_data_url" width="200" height="200" alt="GPT 2FA 二维码" class="qr-img" style="display:block;margin:10px auto" />
          </template>
          <p v-else class="dim">该账号尚未绑定 2FA，可点击「一键换绑 2FA」直接开启绑定。</p>
          <div v-if="secretData.recovery_code" class="secret-line" style="margin-top: 10px">
            <span>恢复码：</span><code>{{ secretData.recovery_code }}</code>
            <el-button size="small" :icon="CopyDocument" @click="copyText(secretData.recovery_code, '恢复码')">复制</el-button>
          </div>
        </template>
      </div>
      <template #footer><el-button @click="secretDialog = false">关闭</el-button></template>
    </el-dialog>
  </section>
</template>

<style scoped>
.section-card { padding: 18px 20px; margin-bottom: 16px; }
.section-card h3 { margin: 0 0 8px; }
.toolbar-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
.preview-box { margin-top: 14px; }
.opts-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-bottom: 10px; }
.option-checks { display: flex; flex-wrap: wrap; gap: 8px 18px; }
.table-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
.job-title { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.code-cell { display: flex; align-items: center; gap: 8px; }
.totp-digits { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 16px; letter-spacing: 1px; color: var(--el-color-primary); }
.row-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.new-2fa-card { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; padding: 14px; border: 1px solid var(--el-color-success-light-5); background: var(--el-color-success-light-9); border-radius: 10px; margin-bottom: 12px; }
.new-2fa-card-warn { border-color: var(--el-color-danger-light-3); background: var(--el-color-danger-light-9); }
.warn-text { margin: 0 0 8px; color: var(--el-color-danger); font-size: 13px; }
.new-2fa-info { flex: 1 1 260px; min-width: 0; }
.new-2fa-info h4 { margin: 0 0 8px; }
.secret-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.secret-line code { padding: 4px 8px; border-radius: 6px; background: var(--el-bg-color); border: 1px solid var(--el-border-color); font-size: 13px; overflow-wrap: anywhere; }
.qr-img { border-radius: 8px; background: #fff; padding: 6px; border: 1px solid var(--el-border-color); }
.exports-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.export-block { border: 1px solid var(--el-border-color-lighter); border-radius: 8px; padding: 12px; min-width: 0; }
.log-pre { margin: 8px 0 0; max-height: 200px; overflow: auto; padding: 10px 12px; border-radius: 8px; background: var(--el-fill-color-light); font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }

@media (max-width: 820px) {
  .opts-grid, .exports-grid { grid-template-columns: 1fr; }
}
@media (max-width: 480px) {
  .section-card { padding: 14px; }
}
</style>

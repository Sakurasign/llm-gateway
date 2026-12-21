<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { CopyDocument, Delete, Download, Key, Refresh, Upload } from '@element-plus/icons-vue'
import {
  ApiError,
  api,
  consoleSession,
  type CodexAccountResult,
  type CodexConvertResult,
  type CodexJobSnapshot,
  type CodexSMSBalanceInfo,
  type CodexTOTPPreview,
  type SubscriptionPool
} from '../api/client'
import type { AccountProxy } from '../api/types'
import CodexRemoteScreen from '../components/CodexRemoteScreen.vue'
import { loadPref, savePref, usePersistedRef } from '../utils/prefs'

const isExportFmt = (v: unknown): v is 'sub2api' | 'cockpit' | 'cpa' | 'auth_json' =>
  v === 'sub2api' || v === 'cockpit' || v === 'cpa' || v === 'auth_json'
const isToolsTab = (v: unknown): v is 'extract' | 'transfer' | 'integrations' =>
  v === 'extract' || v === 'transfer' || v === 'integrations'
const isInputMode = (v: unknown): v is 'single' | 'batch' => v === 'single' || v === 'batch'

const router = useRouter()
const activeTab = usePersistedRef<'extract' | 'transfer' | 'integrations'>('codex.active_tab', 'extract', isToolsTab)
const pools = ref<SubscriptionPool[]>([])
const proxies = ref<AccountProxy[]>([])
const codexPools = computed(() => pools.value.filter(p => p.provider === 'codex_subscription'))
const headlessOnly = computed(() => Boolean(consoleSession?.value?.browser_headless_only))
let unmounted = false
const showLiveScreen = ref(false)
const uploadingTarget = ref<string>('')

// Tab 3: Direct push (CPA / Sub2API / Cockpit) + Mail API auto OTP
const intLoading = ref(false)
const intSaving = ref(false)
const cpaForm = ref({ base_url: '', management_key: '', has_key: false, enabled: false })
const sub2Form = ref({ base_url: '', admin_email: '', admin_password: '', has_password: false, enabled: false })
const cockpitForm = ref({ base_url: '', api_key: '', has_key: false, include_sensitive: false, enabled: false })
const mailForm = ref({ base_url: '', admin_key: '', has_key: false, domains_text: '', enabled: false })
const smsForm = ref({ base_url: 'https://chataiapi.online', api_key: '', has_key: false, country: '187', enabled: false })
const smsBalanceLoading = ref(false)
const smsBalanceInfo = ref<CodexSMSBalanceInfo>()

// Tab 2: Three-way config converter (Cockpit <-> Sub2API <-> CPA <-> auth.json)
const convertInput = ref('')
const convertTarget = usePersistedRef<'sub2api' | 'cockpit' | 'cpa' | 'auth_json'>('codex.convert_target', 'sub2api', isExportFmt)
const convertIncludeSensitive = usePersistedRef<boolean>('codex.convert_include_sensitive', false)
const converting = ref(false)
const convertResult = ref<CodexConvertResult>()

// Unified Tab 1: Single-login Extract Sub2API / Cockpit Tools Config & Optional 2FA Rotation
const inputMode = usePersistedRef<'single' | 'batch'>('codex.input_mode', 'single', isInputMode)
const form = ref({
  email: '',
  password: '',
  totp_secret: '',
  batch_text: '',
  proxy_id: loadPref<number>('codex.proxy_id', 0), // 0 = 直连；>0 = IP 管理中的出站代理 ID；-1 = 手动输入临时代理
  proxy: loadPref<string>('codex.manual_proxy', ''),
  pool_group_id: loadPref<number>('codex.pool_group_id', 0), // 0 = 自动写入默认 Codex 账号池；-1 = 仅导出不写入网关
  rotate_2fa: loadPref<boolean>('codex.rotate_2fa', false),
  keep_session: loadPref<boolean>('codex.keep_session', true),
  save_to_vault: loadPref<boolean>('codex.save_to_vault', true),
  sms_enabled: loadPref<boolean>('codex.sms_enabled', false),
  sms_api_key: '',
  sms_country: loadPref<string>('codex.sms_country', '187'),
  show_browser: true,
  include_sensitive: false
})

watch(
  () => [
    form.value.proxy_id,
    form.value.proxy,
    form.value.pool_group_id,
    form.value.rotate_2fa,
    form.value.keep_session,
    form.value.save_to_vault,
    form.value.sms_enabled,
    form.value.sms_country
  ] as const,
  ([proxyId, manualProxy, poolGroupId, rotate2fa, keepSession, saveToVault, smsEnabled, smsCountry]) => {
    savePref('codex.proxy_id', proxyId)
    savePref('codex.manual_proxy', manualProxy)
    savePref('codex.pool_group_id', poolGroupId)
    savePref('codex.rotate_2fa', rotate2fa)
    savePref('codex.keep_session', keepSession)
    savePref('codex.save_to_vault', saveToVault)
    savePref('codex.sms_enabled', smsEnabled)
    savePref('codex.sms_country', smsCountry)
  }
)

// TOTP quick preview helper
const totpPreview = ref<CodexTOTPPreview>()
const totpLoading = ref(false)

// Live batch smart-parse preview
const batchPreview = ref<{ accounts: { email: string; has_password: boolean; has_2fa: boolean; totp_secret: string }[]; skipped: number; issues: string[] }>()
let batchPreviewTimer: ReturnType<typeof setTimeout> | null = null
let batchPreviewSeq = 0

watch(
  () => form.value.batch_text,
  val => {
    if (batchPreviewTimer !== null) {
      clearTimeout(batchPreviewTimer)
      batchPreviewTimer = null
    }
    if (!val.trim()) {
      batchPreviewSeq++
      batchPreview.value = undefined
      return
    }
    const seq = ++batchPreviewSeq
    batchPreviewTimer = setTimeout(async () => {
      try {
        const res = await api.parseCodexAccounts(val)
        if (!unmounted && seq === batchPreviewSeq) {
          batchPreview.value = res
        }
      } catch {
        // Ignore transient preview errors.
      }
    }, 300)
  }
)

// Active job & serialized polling (prevents overlapping/out-of-order responses)
const starting = ref(false)
const rotatingLive = ref(false)
const activeJob = ref<CodexJobSnapshot>()
const manualCode = ref('')
const submittingCode = ref(false)
const pollError = ref('')
let clearingJobId: string | null = null
let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollEpoch = 0
let pollFailCount = 0

// Tab 2: Stored account export & Sub2 / Cockpit / CPA import
const exportFormat = usePersistedRef<'sub2api' | 'cockpit' | 'cpa' | 'auth_json'>('codex.export_format', 'sub2api', isExportFmt)
const exportedJson = ref('')
const exportedCount = ref(0)
const exporting = ref(false)

const importPoolId = usePersistedRef<number | undefined>('codex.import_pool_id', undefined, (v): v is number | undefined => v === undefined || typeof v === 'number')
const importText = ref('')
const importReplace = usePersistedRef<boolean>('codex.import_replace', false)
const importing = ref(false)
const importSummary = ref('')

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

async function loadPools() {
  try {
    pools.value = (await api.subscriptionPools()).data
    if (form.value.pool_group_id > 0 && !codexPools.value.some(p => p.id === form.value.pool_group_id)) {
      form.value.pool_group_id = 0
    }
    if (importPoolId.value && !codexPools.value.some(p => p.id === importPoolId.value)) {
      importPoolId.value = undefined
    }
    if (!importPoolId.value && codexPools.value.length > 0) {
      importPoolId.value = codexPools.value[0].id
    }
  } catch {
    // Non-fatal: pools may not exist yet or user may only want Sub2/Cockpit export.
  }
}

async function loadProxies() {
  try {
    proxies.value = (await api.proxies()).data
    if (form.value.proxy_id > 0 && !proxies.value.some(p => p.id === form.value.proxy_id)) {
      form.value.proxy_id = 0
    }
  } catch {
    // Non-fatal.
  }
}

async function loadIntegrations() {
  intLoading.value = true
  try {
    const cfg = await api.getCodexIntegrations()
    if (unmounted) return
    cpaForm.value = {
      base_url: cfg.cpa.base_url || '',
      management_key: '',
      has_key: cfg.cpa.has_management_key,
      enabled: cfg.cpa.enabled
    }
    sub2Form.value = {
      base_url: cfg.sub2api.base_url || '',
      admin_email: cfg.sub2api.admin_email || '',
      admin_password: '',
      has_password: cfg.sub2api.has_admin_password,
      enabled: cfg.sub2api.enabled
    }
    cockpitForm.value = {
      base_url: cfg.cockpit?.base_url || '',
      api_key: '',
      has_key: Boolean(cfg.cockpit?.has_api_key),
      include_sensitive: Boolean(cfg.cockpit?.include_sensitive),
      enabled: Boolean(cfg.cockpit?.enabled)
    }
    mailForm.value = {
      base_url: cfg.mail.base_url || '',
      admin_key: '',
      has_key: cfg.mail.has_admin_key,
      domains_text: (cfg.mail.auto_mail_domains || []).join(', '),
      enabled: cfg.mail.enabled
    }
    smsForm.value = {
      base_url: cfg.sms?.base_url || 'https://chataiapi.online',
      api_key: '',
      has_key: Boolean(cfg.sms?.has_api_key),
      country: cfg.sms?.country || '187',
      enabled: Boolean(cfg.sms?.enabled)
    }
    if (!form.value.sms_country && cfg.sms?.country) {
      form.value.sms_country = cfg.sms.country
    }
  } catch {
    // Non-fatal.
  } finally {
    intLoading.value = false
  }
}

async function saveIntegration(kind: 'cpa' | 'sub2api' | 'cockpit' | 'mail' | 'sms', inlineSMSKey?: string) {
  intSaving.value = true
  try {
    const payload: Parameters<typeof api.saveCodexIntegrations>[0] = {}
    if (kind === 'cpa') {
      payload.cpa = {
        base_url: cpaForm.value.base_url.trim(),
        management_key: cpaForm.value.management_key || undefined,
        enabled: cpaForm.value.enabled
      }
    } else if (kind === 'sub2api') {
      payload.sub2api = {
        base_url: sub2Form.value.base_url.trim(),
        admin_email: sub2Form.value.admin_email.trim(),
        admin_password: sub2Form.value.admin_password || undefined,
        enabled: sub2Form.value.enabled
      }
    } else if (kind === 'cockpit') {
      payload.cockpit = {
        base_url: cockpitForm.value.base_url.trim(),
        api_key: cockpitForm.value.api_key || undefined,
        include_sensitive: cockpitForm.value.include_sensitive,
        enabled: cockpitForm.value.enabled
      }
    } else if (kind === 'sms') {
      const keyVal = inlineSMSKey !== undefined ? inlineSMSKey.trim() : smsForm.value.api_key.trim()
      payload.sms = {
        base_url: (smsForm.value.base_url || 'https://chataiapi.online').trim(),
        api_key: keyVal || undefined,
        country: inlineSMSKey !== undefined ? form.value.sms_country : smsForm.value.country,
        enabled: inlineSMSKey !== undefined ? true : smsForm.value.enabled
      }
    } else {
      const domains = mailForm.value.domains_text
        .split(/[\s,，;；]+/)
        .map(s => s.trim())
        .filter(Boolean)
      payload.mail = {
        base_url: mailForm.value.base_url.trim(),
        admin_key: mailForm.value.admin_key || undefined,
        auto_mail_domains: domains,
        enabled: mailForm.value.enabled
      }
    }
    const cfg = await api.saveCodexIntegrations(payload)
    if (unmounted) return
    cpaForm.value.has_key = cfg.cpa.has_management_key
    cpaForm.value.management_key = ''
    sub2Form.value.has_password = cfg.sub2api.has_admin_password
    sub2Form.value.admin_password = ''
    cockpitForm.value.has_key = Boolean(cfg.cockpit?.has_api_key)
    cockpitForm.value.api_key = ''
    mailForm.value.has_key = cfg.mail.has_admin_key
    mailForm.value.admin_key = ''
    if (cfg.sms) {
      smsForm.value.has_key = Boolean(cfg.sms.has_api_key)
      smsForm.value.base_url = cfg.sms.base_url || 'https://chataiapi.online'
      smsForm.value.country = cfg.sms.country || '187'
      smsForm.value.enabled = Boolean(cfg.sms.enabled)
      smsForm.value.api_key = ''
    }
    if (inlineSMSKey !== undefined) {
      form.value.sms_api_key = ''
    }
    ElMessage.success('配置已加密保存')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    intSaving.value = false
  }
}

async function checkSMSBalance(fromInline = false) {
  const apiKey = (fromInline ? form.value.sms_api_key : smsForm.value.api_key).trim()
  if (!apiKey && !smsForm.value.has_key) {
    ElMessage.warning('请先输入接码 API Key 或 SMS- 网页卡密')
    return
  }
  smsBalanceLoading.value = true
  try {
    const info = await api.testCodexSMSBalance({
      base_url: (smsForm.value.base_url || 'https://chataiapi.online').trim(),
      api_key: apiKey || undefined,
      country: fromInline ? form.value.sms_country : smsForm.value.country
    })
    if (unmounted) return
    smsBalanceInfo.value = info
    ElMessage.success(info.message || '接码密钥校验成功')
  } catch (e) {
    smsBalanceInfo.value = undefined
    ElMessage.error((e as Error).message)
  } finally {
    smsBalanceLoading.value = false
  }
}

async function uploadJobToTarget(target: 'cpa' | 'sub2api' | 'cockpit', email = '') {
  if (!activeJob.value || uploadingTarget.value) return
  const key = `${target}:${email || 'all'}`
  uploadingTarget.value = key
  try {
    const res = await api.uploadCodexJob(activeJob.value.id, target, email)
    const label = target === 'cpa' ? 'CPA' : target === 'cockpit' ? 'Cockpit' : 'Sub2API'
    if (res.failed === 0) {
      ElMessage.success(`已成功推送 ${res.success} 个账号到 ${label}`)
    } else {
      const firstErr = res.details.find(d => d.status === 'error')?.error || ''
      ElMessage.warning(`${label} 推送完成：成功 ${res.success}，失败 ${res.failed}${firstErr ? `（${firstErr}）` : ''}`)
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    uploadingTarget.value = ''
  }
}

async function uploadAllStoredToTarget(target: 'cpa' | 'sub2api' | 'cockpit') {
  if (uploadingTarget.value) return
  const key = `stored:${target}`
  uploadingTarget.value = key
  try {
    const res = await api.uploadStoredCodexAccounts(target)
    const label = target === 'cpa' ? 'CPA' : target === 'cockpit' ? 'Cockpit' : 'Sub2API'
    if (res.failed === 0) {
      ElMessage.success(`已成功推送本网关全部 ${res.success} 个账号到 ${label}`)
    } else {
      const firstErr = res.details.find(d => d.status === 'error')?.error || ''
      ElMessage.warning(`${label} 批量推送：成功 ${res.success}，失败 ${res.failed}${firstErr ? `（${firstErr}）` : ''}`)
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    uploadingTarget.value = ''
  }
}

const formatDisplayNames: Record<string, string> = {
  sub2api: 'Sub2API',
  cockpit: 'Cockpit Tools',
  cpa: 'CPA',
  auth_json: 'Codex auth.json'
}

async function readConvertFiles(event: Event) {
  const input = event.target as HTMLInputElement
  const files = Array.from(input.files || [])
  input.value = ''
  if (files.length === 0) return
  try {
    if (files.length === 1) {
      if (files[0].size > 5 * 1024 * 1024) {
        ElMessage.error('单个文件不能超过 5 MB')
        return
      }
      convertInput.value = await files[0].text()
    } else {
      const merged: unknown[] = []
      for (const f of files) {
        if (f.size > 5 * 1024 * 1024) continue
        const parsed = JSON.parse((await f.text()).replace(/^\uFEFF/, ''))
        if (Array.isArray(parsed)) merged.push(...parsed)
        else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).accounts)) {
          merged.push(...((parsed as Record<string, unknown>).accounts as unknown[]))
        } else {
          merged.push(parsed)
        }
      }
      convertInput.value = JSON.stringify(merged, null, 2)
      ElMessage.success(`已合并 ${files.length} 个配置文件，点击「立即转换」即可输出目标格式`)
    }
    convertResult.value = undefined
  } catch (e) {
    ElMessage.error(`读取配置文件失败：${(e as Error).message}`)
  }
}

async function runConvertConfig() {
  if (!convertInput.value.trim() || converting.value) {
    ElMessage.warning('请先上传或粘贴 Cockpit / Sub2API / CPA 配置文件 JSON')
    return
  }
  converting.value = true
  try {
    const res = await api.convertCodexConfig(convertInput.value, convertTarget.value, convertIncludeSensitive.value)
    if (unmounted) return
    convertResult.value = res
    const srcLabel = formatDisplayNames[res.source_format] || res.source_format
    const dstLabel = formatDisplayNames[res.target_format] || res.target_format
    ElMessage.success(`已识别为 ${srcLabel}，成功转换为 ${dstLabel}（共 ${res.count} 个账号）`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    converting.value = false
  }
}

function formatProxyLabel(p: AccountProxy): string {
  const host = p.host.includes(':') ? `[${p.host}]` : p.host
  return `${p.name}（${p.protocol}://${host}:${p.port}）`
}

async function checkTOTP(secret: string, email = '') {
  const trimmed = secret.trim()
  if (!trimmed) {
    ElMessage.warning('请先输入 2FA 密钥或 otpauth 链接')
    return
  }
  totpLoading.value = true
  try {
    totpPreview.value = await api.previewCodexTOTP(trimmed, email.trim())
  } catch (e) {
    totpPreview.value = undefined
    ElMessage.error((e as Error).message)
  } finally {
    totpLoading.value = false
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
  const schedule = () => {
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
          schedule()
        } else {
          stopPolling()
          void loadPools()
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
          schedule()
        } else {
          stopPolling()
          pollError.value = `轮询任务状态连续失败：${(e as Error).message}`
          ElMessage.error(pollError.value)
        }
      }
    }, 1200)
  }
  schedule()
}

function resumePolling() {
  if (!activeJob.value || unmounted) return
  startPolling(activeJob.value.id)
}

async function startJob() {
  if (starting.value) return
  if (inputMode.value === 'single') {
    if (!form.value.email.trim()) {
      ElMessage.warning('请输入 GPT 邮箱')
      return
    }
    if (form.value.rotate_2fa && !form.value.password) {
      ElMessage.warning('同时更换 2FA 时需要填写 GPT 登录密码')
      return
    }
  } else if (!form.value.batch_text.trim()) {
    ElMessage.warning('请粘贴至少一行账号（支持 邮箱----密码----2FA 或每行纯邮箱走验证码登录）')
    return
  }
  if (form.value.sms_enabled && !form.value.sms_api_key.trim() && !smsForm.value.has_key) {
    ElMessage.warning('已勾选自动手机号接码，请先填写接码密钥（API Key 或 SMS- 网页卡密）')
    return
  }

  starting.value = true
  try {
    const mode = form.value.rotate_2fa ? 'rotate_and_extract' as const : 'extract' as const
    const headless = headlessOnly.value || !form.value.show_browser
    const targetPoolId = form.value.pool_group_id > 0 ? form.value.pool_group_id : 0
    const autoAddToGateway = form.value.pool_group_id >= 0
    const proxyId = form.value.proxy_id > 0 ? form.value.proxy_id : 0
    const rawProxy = form.value.proxy_id === -1 ? form.value.proxy.trim() : ''
    const smsOpts = form.value.sms_enabled
      ? {
          sms_enabled: true,
          sms_api_key: form.value.sms_api_key.trim() || undefined,
          sms_country: form.value.sms_country || '187',
          sms_base_url: (smsForm.value.base_url || 'https://chataiapi.online').trim()
        }
      : { sms_enabled: false }
    const payload = inputMode.value === 'single'
      ? {
          mode,
          accounts: [{
            email: form.value.email.trim(),
            password: form.value.password,
            totp_secret: form.value.totp_secret.trim()
          }],
          proxy_id: proxyId,
          proxy: rawProxy,
          headless,
          include_sensitive: form.value.include_sensitive,
          keep_session: !form.value.rotate_2fa && form.value.keep_session,
          save_to_vault: form.value.save_to_vault,
          auto_add_to_gateway: autoAddToGateway,
          pool_group_id: targetPoolId,
          ...smsOpts
        }
      : {
          mode,
          batch_text: form.value.batch_text,
          proxy_id: proxyId,
          proxy: rawProxy,
          headless,
          include_sensitive: form.value.include_sensitive,
          keep_session: false,
          save_to_vault: form.value.save_to_vault,
          auto_add_to_gateway: autoAddToGateway,
          pool_group_id: targetPoolId,
          ...smsOpts
        }
    const snap = await api.createCodexJob(payload)
    // Release sensitive form inputs immediately upon job acceptance (P2-04).
    form.value.password = ''
    form.value.totp_secret = ''
    form.value.batch_text = ''
    totpPreview.value = undefined
    if (unmounted) return
    activeJob.value = snap
    manualCode.value = ''
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success(
      form.value.rotate_2fa
        ? (autoAddToGateway ? '已启动全自动后台换绑 2FA、加入网关并生成配置（无需手动登录）' : '已启动全自动后台换绑 2FA 并提取配置（仅导出，不写入网关）')
        : (autoAddToGateway ? '已启动全自动后台添加至网关并生成 Sub2 / Cockpit 配置（无需手动登录）' : '已启动全自动后台提取 Sub2 / Cockpit 配置（仅导出，不写入网关）')
    )
  } catch (e) {
    if (!unmounted) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    starting.value = false
  }
}

async function rotateInCurrentSession() {
  if (!activeJob.value || rotatingLive.value) return
  const targetId = activeJob.value.id
  rotatingLive.value = true
  try {
    const snap = await api.rotateCodexJobSession(targetId)
    if (unmounted || activeJob.value?.id !== targetId) return
    activeJob.value = snap
    pollError.value = ''
    startPolling(snap.id)
    ElMessage.success('正在复用当前会话换绑 2FA（无需重新登录）')
  } catch (e) {
    if (!unmounted && activeJob.value?.id === targetId) {
      ElMessage.error((e as Error).message)
    }
  } finally {
    rotatingLive.value = false
  }
}

async function sendInteractiveCode() {
  if (!activeJob.value || !manualCode.value.trim() || submittingCode.value) return
  submittingCode.value = true
  try {
    await api.submitCodexJobInput(activeJob.value.id, manualCode.value.trim())
    if (unmounted) return
    manualCode.value = ''
    ElMessage.success('验证码已提交，正在继续')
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
    // Only treat HTTP 404 as already cleared; never swallow 500/network errors based on message text (P2-01).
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
  showLiveScreen.value = false
  pollError.value = ''
  form.value.password = ''
  form.value.totp_secret = ''
  form.value.batch_text = ''
  totpPreview.value = undefined
  ElMessage.success('已关闭会话并从服务端内存清除本次凭据结果')
}

function hasCockpitSyncedSecret(res: CodexAccountResult): boolean {
  const raw = activeJob.value?.cockpit_json
  if (!raw || !res.new_totp_secret) return false
  try {
    const parsed = JSON.parse(raw)
    if (!Array.isArray(parsed)) return false
    const targetEmail = res.email.trim().toLowerCase()
    return parsed.some(
      (item: unknown) =>
        typeof item === 'object' &&
        item !== null &&
        typeof (item as Record<string, unknown>).email === 'string' &&
        ((item as Record<string, unknown>).email as string).trim().toLowerCase() === targetEmail &&
        (item as Record<string, unknown>).two_factor_secret === res.new_totp_secret
    )
  } catch {
    return false
  }
}

async function copyText(text: string, label: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(`${label}已复制`)
  } catch {
    ElMessage.warning('无法访问剪贴板，请手动全选复制')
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

async function quickExportStored(fmt: 'sub2api' | 'cockpit') {
  if (exporting.value) return
  exporting.value = true
  try {
    const res = await api.exportCodexAccounts(fmt)
    downloadJson(res.json, fmt === 'sub2api' ? 'sub2api-gpt-accounts.json' : 'cockpit-tools-gpt-accounts.json')
    ElMessage.success(`已导出本网关 ${res.count} 个 GPT 账号的 ${fmt === 'sub2api' ? 'Sub2API' : 'Cockpit Tools'} 配置`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    exporting.value = false
  }
}

async function runExportStored() {
  if (exporting.value) return
  exporting.value = true
  exportedJson.value = ''
  exportedCount.value = 0
  try {
    const res = await api.exportCodexAccounts(exportFormat.value)
    exportedJson.value = res.json
    exportedCount.value = res.count
    ElMessage.success(`已导出 ${res.count} 个 ChatGPT / Codex 账号`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    exporting.value = false
  }
}

async function readImportFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  if (file.size > 4 * 1024 * 1024) {
    ElMessage.error('文件不能超过 4 MB')
    return
  }
  try {
    importText.value = await file.text()
    importSummary.value = ''
  } catch {
    ElMessage.error('无法读取文件')
  }
}

async function runImportToPool() {
  if (!importPoolId.value) {
    ElMessage.warning('请先选择目标 ChatGPT / Codex 订阅分组')
    return
  }
  if (!importText.value.trim()) {
    ElMessage.warning('请上传或粘贴 Sub2API / Cockpit Tools JSON')
    return
  }
  importing.value = true
  importSummary.value = ''
  try {
    const res = await api.importSubscriptionPoolCodex(importPoolId.value, importText.value, importReplace.value)
    const fmtLabel = res.format === 'sub2api' ? 'Sub2API' : res.format === 'auth_json' ? 'Codex auth.json' : 'Cockpit Tools / Codex'
    importSummary.value = `已识别为 ${fmtLabel} 格式，成功导入 ${res.imported} 个账号。`
    ElMessage.success(importSummary.value)
    importText.value = ''
    await loadPools()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importing.value = false
  }
}

onMounted(() => {
  void loadPools()
  void loadProxies()
  void loadIntegrations()
})
onUnmounted(() => {
  unmounted = true
  stopPolling()
})
</script>

<template>
  <section class="workspace-page" aria-labelledby="codex-tools-heading">
    <div class="page-heading">
      <div>
        <h1 id="codex-tools-heading">GPT 账号工具</h1>
        <p>输入或粘贴 GPT 账号、密码与 2FA，<strong>直接打开 OpenAI Codex OAuth 授权页并自动捕获本地回调（<code>localhost:1455/auth/callback</code>）换取 Token</strong>，自动导入网关并生成 <strong>Sub2API / Cockpit Tools / CPA</strong> 配置文件；若勾选换绑 2FA，则在提号完成后同会话自动更换新 2FA。</p>
      </div>
      <div class="export-actions">
        <el-button type="primary" plain :icon="Download" :loading="exporting" title="导出当前网关全站已授权 Codex 账号的 Sub2API 配置" @click="quickExportStored('sub2api')">导出全站 Sub2API</el-button>
        <el-button type="primary" plain :icon="Download" :loading="exporting" title="导出当前网关全站已授权 Codex 账号的 Cockpit Tools 配置" @click="quickExportStored('cockpit')">导出全站 Cockpit</el-button>
        <el-button :icon="Refresh" @click="loadPools(); loadProxies()">刷新</el-button>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="codex-tabs">
      <!-- Tab 1: Unified Extract & Single-Login 2FA Rotation -->
      <el-tab-pane label="提取配置 & 换绑 2FA" name="extract">
        <section class="console-card tool-card">
          <div class="mode-switch">
            <el-radio-group v-model="inputMode" aria-label="输入模式">
              <el-radio-button value="single">单个 GPT 账号</el-radio-button>
              <el-radio-button value="batch">批量导入（每行一个）</el-radio-button>
            </el-radio-group>
          </div>

          <el-form label-position="top" @submit.prevent="startJob">
            <template v-if="inputMode === 'single'">
              <div class="tool-grid">
                <el-form-item label="GPT 邮箱" required>
                  <el-input v-model="form.email" aria-label="提取 GPT 邮箱" placeholder="user@example.com" autocomplete="off" />
                </el-form-item>
                <el-form-item :label="form.rotate_2fa ? 'GPT 密码' : 'GPT 密码（可留空，留空自动走邮箱验证码登录）'" :required="form.rotate_2fa">
                  <el-input v-model="form.password" aria-label="提取 GPT 密码" type="password" show-password autocomplete="new-password" placeholder="输入密码，或留空走一次性邮箱验证码登录" />
                </el-form-item>
              </div>
              <el-form-item label="2FA 密钥（支持纯 Base32、otpauth:// 或 https://2fa.live/tok/... 自动去掉网址前缀，无 2FA 可留空）">
                <div class="inline-row">
                  <el-input v-model="form.totp_secret" aria-label="提取 2FA 密钥" autocomplete="off" placeholder="例如 JBSWY3DPEHPK3PXP 或 https://2fa.live/tok/JBSWY3DPEHPK3PXP" />
                  <el-button :icon="Key" :loading="totpLoading" @click="checkTOTP(form.totp_secret, form.email)">验证 2FA</el-button>
                </div>
              </el-form-item>
            </template>

            <template v-else>
              <el-form-item label="智能粘贴 GPT 账号（自动忽略无关文字、多余字段与 https://2fa.live/tok/ 网址前缀，只提取账号、密码、2FA）" required>
                <el-input
                  v-model="form.batch_text"
                  type="textarea"
                  :rows="5"
                  aria-label="批量 GPT 账号"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder="可直接粘贴含无关信息的内容，例如：&#10;user1@example.com----password1----https://2fa.live/tok/JBSWY3DPEHPK3PXP&#10;账号user2@example.com----密码password2--2faGEZDGNBVGY3TQOJQ"
                />
              </el-form-item>
              <div v-if="batchPreview" style="margin-bottom: 14px">
                <el-alert
                  v-if="batchPreview.issues.length > 0"
                  type="warning"
                  :closable="false"
                  :title="batchPreview.issues.join('；')"
                  style="margin-bottom: 8px"
                />
                <div v-if="batchPreview.accounts.length > 0" class="dim" style="margin-bottom: 6px">
                  已识别 <strong>{{ batchPreview.accounts.length }}</strong> 个账号{{ batchPreview.skipped > 0 ? `（已自动忽略 ${batchPreview.skipped} 行无关信息）` : '' }}：
                </div>
                <el-table v-if="batchPreview.accounts.length > 0" :data="batchPreview.accounts" size="small" border max-height="180">
                  <el-table-column prop="email" label="GPT 邮箱" min-width="200" show-overflow-tooltip />
                  <el-table-column label="已识别密码" width="100">
                    <template #default="{ row }">
                      <el-tag size="small" :type="row.has_password ? 'success' : 'info'">{{ row.has_password ? '已提取' : '无密码' }}</el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="已识别 2FA" min-width="150">
                    <template #default="{ row }">
                      <el-tag v-if="row.has_2fa" size="small" type="success">{{ row.totp_secret }}</el-tag>
                      <span v-else class="dim">无 2FA</span>
                    </template>
                  </el-table-column>
                </el-table>
              </div>
            </template>

            <el-alert v-if="totpPreview" type="info" :closable="true" style="margin-bottom: 14px" @close="totpPreview = undefined">
              <template #title>
                2FA 密钥有效 · 当前 6 位验证码：<strong>{{ totpPreview.code }}</strong>（剩余 {{ totpPreview.remaining_seconds }} 秒）
              </template>
            </el-alert>

            <div class="tool-grid">
              <el-form-item>
                <template #label>
                  <div style="display:flex;align-items:center;justify-content:space-between;width:100%;gap:8px">
                    <span>出站代理（可选）</span>
                    <el-button link type="primary" size="small" @click="router.push('/ips')">管理代理 IP</el-button>
                  </div>
                </template>
                <el-select v-model="form.proxy_id" aria-label="选择出站代理" style="width: 100%">
                  <el-option :value="0" label="直连（不使用代理）" />
                  <el-option v-for="p in proxies" :key="p.id" :value="p.id" :label="formatProxyLabel(p)" />
                  <el-option :value="-1" label="手动输入临时代理地址..." />
                </el-select>
                <el-input
                  v-if="form.proxy_id === -1"
                  v-model="form.proxy"
                  style="margin-top: 8px"
                  aria-label="提取出站代理"
                  placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:7890"
                  autocomplete="off"
                />
              </el-form-item>
              <el-form-item label="自动添加到本网关 Codex 账号池（默认开启）">
                <el-select v-model="form.pool_group_id" aria-label="目标 Sakura 分组" style="width: 100%">
                  <el-option :value="0" label="默认：自动加入 Codex 池" />
                  <el-option v-for="pool in codexPools" :key="pool.id" :value="pool.id" :label="`写入分组：${pool.name}（${pool.active_count}/${pool.account_count}）`" />
                  <el-option :value="-1" label="仅导出，不写入网关" />
                </el-select>
              </el-form-item>
            </div>

            <div class="option-panel">
              <el-checkbox v-model="form.rotate_2fa">
                <strong>同时自动更换新的 2FA</strong>
              </el-checkbox>
              <el-checkbox v-model="form.save_to_vault">自动同步保存到「GPT 2FA 管理」</el-checkbox>
              <el-checkbox v-if="inputMode === 'single' && !form.rotate_2fa" v-model="form.keep_session">
                完成后保留后台会话 5 分钟
              </el-checkbox>
              <el-checkbox v-model="form.sms_enabled">
                <strong>开启自动手机号接码（chataiapi.online/sms）</strong>
                <span class="dim" style="margin-left: 6px">遇到 OpenAI 手机号验证自动取号发短信；60 秒未收码或号码不可用自动换号（最多换 5 次）</span>
              </el-checkbox>
            </div>

            <div v-if="form.sms_enabled" class="sms-config-box">
              <div class="sms-config-head">
                <strong>自动接码配置（美国渠道 · chataiapi.online）</strong>
                <div style="display:flex;align-items:center;gap:12px">
                  <a href="https://wzyp.cn/item/mayura" target="_blank" rel="noopener noreferrer" class="sms-link">购买接码卡密 ↗</a>
                  <a href="https://chataiapi.online/sms/" target="_blank" rel="noopener noreferrer" class="sms-link">网页接码 ↗</a>
                </div>
              </div>
              <div class="tool-grid">
                <el-form-item :label="smsForm.has_key ? '接码密钥（已加密保存，留空直接使用已保存密钥）' : '接码密钥（API Key 或 SMS- 网页卡密）'" :required="!smsForm.has_key" style="margin-bottom: 10px">
                  <div class="inline-row">
                    <el-input
                      v-model="form.sms_api_key"
                      type="password"
                      show-password
                      autocomplete="new-password"
                      aria-label="自动接码密钥"
                      :placeholder="smsForm.has_key ? '已加密保存，输入新密钥可覆盖' : '粘贴 API Key（/sms/api-portal）或 SMS- 网页卡密'"
                    />
                    <el-button :loading="smsBalanceLoading" @click="checkSMSBalance(true)">查额度</el-button>
                    <el-button v-if="form.sms_api_key.trim()" type="primary" plain :loading="intSaving" @click="saveIntegration('sms', form.sms_api_key)">记住密钥</el-button>
                  </div>
                </el-form-item>
                <el-form-item label="接码渠道" style="margin-bottom: 10px">
                  <el-select v-model="form.sms_country" aria-label="接码渠道" style="width: 100%">
                    <el-option value="187" label="美国渠道（默认，60 秒未收码自动换号，最多 5 次）" />
                    <el-option value="custom" label="美国备选号池（仅使用备选号池）" />
                  </el-select>
                </el-form-item>
              </div>
              <el-alert
                v-if="smsBalanceInfo"
                type="success"
                :closable="true"
                :title="smsBalanceInfo.message || '接码密钥校验通过'"
                style="margin-top: 4px"
                @close="smsBalanceInfo = undefined"
              />
            </div>

            <div class="action-bar">
              <el-button type="primary" native-type="submit" :loading="starting" :disabled="jobActive">
                {{ form.rotate_2fa ? '先 OAuth 提号导入，再换绑新 2FA' : '开始 OAuth 提号并导入网关' }}
              </el-button>
              <span class="dim">{{ form.save_to_vault ? '账号与新 2FA 将通过 AES-256-GCM 加密同步到「GPT 2FA 管理」。' : '仅在当前内存会话使用，不写入 2FA 管理。' }}</span>
            </div>
          </el-form>
        </section>
      </el-tab-pane>

      <!-- Tab 2: Three-Way Format Converter + Export/Import -->
      <el-tab-pane label="Sub2 / Cockpit / CPA 互转与互导" name="transfer">
        <section class="console-card tool-card" style="margin-bottom: 16px">
          <h3>Cockpit / Sub2API / CPA 配置文件互转</h3>
          <p class="dim">自动识别输入的 <strong>Cockpit Tools</strong>、<strong>Sub2API（sub2api-data v1）</strong>、<strong>CPA（codex-邮箱-plus.json）</strong> 或 <strong>Codex auth.json</strong>，一键无损互转（支持一次多选多个 CPA JSON 合并转换）。</p>
          <div class="transfer-grid">
            <div>
              <el-form label-position="top" @submit.prevent="runConvertConfig">
                <el-form-item label="选择源配置文件（可多选 .json）或直接粘贴">
                  <input type="file" accept=".json,application/json" multiple aria-label="选择要互转的 JSON 文件" class="file-input" @change="readConvertFiles" />
                  <el-input
                    v-model="convertInput"
                    type="textarea"
                    :rows="7"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="粘贴 Cockpit Tools、Sub2API 或 CPA 导出的 JSON 内容..."
                  />
                </el-form-item>
                <el-form-item label="转换为目标格式">
                  <el-radio-group v-model="convertTarget" aria-label="转换目标格式">
                    <el-radio-button value="sub2api">Sub2API</el-radio-button>
                    <el-radio-button value="cockpit">Cockpit Tools</el-radio-button>
                    <el-radio-button value="cpa">CPA JSON</el-radio-button>
                    <el-radio-button value="auth_json">Codex auth.json</el-radio-button>
                  </el-radio-group>
                </el-form-item>
                <el-checkbox v-if="convertTarget === 'cockpit'" v-model="convertIncludeSensitive" style="margin-bottom: 10px">
                  保留源文件中的密码与 2FA 密钥备注
                </el-checkbox>
                <div>
                  <el-button type="primary" :loading="converting" :disabled="!convertInput.trim()" @click="runConvertConfig">立即互转</el-button>
                  <el-button v-if="convertInput" @click="convertInput = ''; convertResult = undefined">清空</el-button>
                </div>
              </el-form>
            </div>

            <div>
              <div v-if="convertResult" class="export-block">
                <div class="export-head">
                  <div>
                    <strong>{{ formatDisplayNames[convertResult.source_format] || convertResult.source_format }} → {{ formatDisplayNames[convertResult.target_format] || convertResult.target_format }}</strong>
                    <div class="dim">已转换 {{ convertResult.count }} 个账号 · {{ convertResult.filename }}</div>
                  </div>
                  <div class="export-actions">
                    <el-button size="small" type="primary" :icon="CopyDocument" @click="copyText(convertResult.json, '转换结果 JSON')">复制 JSON</el-button>
                    <el-button size="small" :icon="Download" @click="downloadJson(convertResult.json, convertResult.filename)">下载文件</el-button>
                  </div>
                </div>
                <el-input :model-value="convertResult.json" type="textarea" :rows="9" readonly class="mono-textarea" />
                <div v-if="convertResult.files && convertResult.files.length > 1" style="margin-top: 10px">
                  <div class="dim" style="margin-bottom: 6px">逐个下载 CPA 单账号文件：</div>
                  <div class="export-actions">
                    <el-button
                      v-for="f in convertResult.files"
                      :key="f.filename"
                      size="small"
                      plain
                      :icon="Download"
                      @click="downloadJson(f.json, f.filename)"
                    >{{ f.filename }}</el-button>
                  </div>
                </div>
              </div>
              <div v-else class="export-block dim" style="padding: 28px 16px; text-align: center">
                在左侧粘贴或上传任意 Cockpit / Sub2API / CPA 配置文件，选择目标格式后点击「立即互转」，转换结果会显示在这里。
              </div>
            </div>
          </div>
        </section>

        <div class="transfer-grid">
          <section class="console-card tool-card">
            <h3>从 Sakura 导出已有 GPT 账号</h3>
            <p class="dim">将 Sakura 网关内已授权的 ChatGPT / Codex 订阅账号直接导出为可立即导入使用的配置文件。</p>
            <el-form label-position="top">
              <el-form-item label="目标格式">
                <el-radio-group v-model="exportFormat" aria-label="导出目标格式">
                  <el-radio-button value="sub2api">Sub2API (sub2api-data v1)</el-radio-button>
                  <el-radio-button value="cockpit">Cockpit Tools</el-radio-button>
                  <el-radio-button value="cpa">CPA JSON</el-radio-button>
                  <el-radio-button value="auth_json">Codex auth.json</el-radio-button>
                </el-radio-group>
              </el-form-item>
              <el-button type="primary" :loading="exporting" @click="runExportStored">生成导出配置</el-button>
            </el-form>

            <div v-if="exportedJson" class="export-block" style="margin-top: 14px">
              <div class="export-head">
                <strong>已生成 {{ exportedCount }} 个账号配置</strong>
                <div class="export-actions">
                  <el-button size="small" :icon="CopyDocument" @click="copyText(exportedJson, '配置 JSON')">复制 JSON</el-button>
                  <el-button size="small" :icon="Download" @click="downloadJson(exportedJson, `sakura-gpt-${exportFormat}.json`)">下载文件</el-button>
                </div>
              </div>
              <el-input :model-value="exportedJson" type="textarea" :rows="8" readonly class="mono-textarea" />
            </div>
          </section>

          <section class="console-card tool-card">
            <h3>将 Sub2API / Cockpit JSON 导入 Sakura</h3>
            <p class="dim">自动识别 Sub2API 导出包、Cockpit Tools 导出 JSON 或 Codex auth.json，写入选定的 ChatGPT / Codex 订阅分组。</p>
            <el-form label-position="top" @submit.prevent="runImportToPool">
              <el-form-item label="目标 ChatGPT / Codex 订阅分组" required>
                <el-select v-model="importPoolId" aria-label="导入目标分组" placeholder="请选择 Codex 订阅分组" style="width: 100%">
                  <el-option v-for="pool in codexPools" :key="pool.id" :value="pool.id" :label="`${pool.name}（有效 ${pool.active_count}/${pool.account_count}）`" />
                </el-select>
              </el-form-item>
              <el-form-item label="选择 JSON 文件或直接粘贴">
                <input type="file" accept=".json,application/json" aria-label="选择 Sub2 或 Cockpit JSON 文件" class="file-input" @change="readImportFile" />
                <el-input
                  v-model="importText"
                  type="textarea"
                  :rows="7"
                  aria-label="粘贴 Sub2 或 Cockpit JSON"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder="粘贴 Sub2API (sub2api-data) 或 Cockpit Tools 导出的 JSON"
                />
              </el-form-item>
              <el-checkbox v-model="importReplace" style="margin-bottom: 12px">允许覆盖已存在的同 ID 账号凭据</el-checkbox>
              <el-alert v-if="importSummary" type="success" :title="importSummary" :closable="false" style="margin-bottom: 12px" />
              <el-button type="primary" :icon="Upload" :loading="importing" :disabled="!importPoolId || !importText.trim()" @click="runImportToPool">立即导入分组</el-button>
            </el-form>
          </section>
        </div>
      </el-tab-pane>

      <!-- Tab 3: Direct Upload to Sub2API / CPA & Auto Mail/SMS OTP -->
      <el-tab-pane label="自动推送 & 接码配置" name="integrations">
        <div class="transfer-grid">
          <section class="console-card tool-card" v-loading="intLoading">
            <h3>Sub2API 一键上传配置</h3>
            <p class="dim">提取 Token 后可直接调用 Sub2API 管理接口自动创建 OpenAI OAuth 账号，也支持一键批量推送全站已存账号。</p>
            <el-form label-position="top" @submit.prevent="saveIntegration('sub2api')">
              <el-form-item label="Sub2API 地址">
                <el-input v-model="sub2Form.base_url" placeholder="http://127.0.0.1:8080" autocomplete="off" />
              </el-form-item>
              <el-form-item label="管理员邮箱">
                <el-input v-model="sub2Form.admin_email" placeholder="admin@sub2api.local" autocomplete="off" />
              </el-form-item>
              <el-form-item :label="sub2Form.has_password ? '管理员密码（已加密保存，留空保持不变）' : '管理员密码'">
                <el-input v-model="sub2Form.admin_password" type="password" show-password autocomplete="new-password" placeholder="输入 Sub2API 管理员密码" />
              </el-form-item>
              <el-checkbox v-model="sub2Form.enabled" style="margin-bottom: 12px">提取成功后自动上传到 Sub2API</el-checkbox>
              <div class="export-actions">
                <el-button type="primary" native-type="submit" :loading="intSaving">保存 Sub2API 配置</el-button>
                <el-button :loading="uploadingTarget === 'stored:sub2api'" @click="uploadAllStoredToTarget('sub2api')">一键推送全站到 Sub2API</el-button>
              </div>
            </el-form>
          </section>

          <section class="console-card tool-card" v-loading="intLoading">
            <h3>CPA 一键上传配置</h3>
            <p class="dim">提取后自动生成 <code>codex-邮箱-plus.json</code> 并通过 <code>/v0/management/auth-files</code> 上传至 CPA 后端。</p>
            <el-form label-position="top" @submit.prevent="saveIntegration('cpa')">
              <el-form-item label="CPA 后端地址">
                <el-input v-model="cpaForm.base_url" placeholder="https://cpa.example.com" autocomplete="off" />
              </el-form-item>
              <el-form-item :label="cpaForm.has_key ? 'Management Key（已加密保存，留空保持不变）' : 'Management Key'">
                <el-input v-model="cpaForm.management_key" type="password" show-password autocomplete="new-password" placeholder="只需填 Key，不需要 Bearer 前缀" />
              </el-form-item>
              <el-checkbox v-model="cpaForm.enabled" style="margin-bottom: 12px">提取成功后自动上传到 CPA</el-checkbox>
              <div class="export-actions">
                <el-button type="primary" native-type="submit" :loading="intSaving">保存 CPA 配置</el-button>
                <el-button :loading="uploadingTarget === 'stored:cpa'" @click="uploadAllStoredToTarget('cpa')">一键推送全站到 CPA</el-button>
              </div>
            </el-form>
          </section>
          <section class="console-card tool-card" v-loading="intLoading">
            <h3>Cockpit Tools 一键上传配置</h3>
            <p class="dim">可推送 Cockpit Tools 标准 JSON 数组到自建 Cockpit 接收端/Webhook；若使用本地桌面版 Cockpit Tools，也可直接点下方按钮一键导出全站配置拖入导入。</p>
            <el-form label-position="top" @submit.prevent="saveIntegration('cockpit')">
              <el-form-item label="Cockpit 接收地址（HTTP/Webhook URL）">
                <el-input v-model="cockpitForm.base_url" placeholder="http://127.0.0.1:xxxx/import 或自定义接收地址" autocomplete="off" />
              </el-form-item>
              <el-form-item :label="cockpitForm.has_key ? 'API Key / Bearer Token（已加密保存，留空保持不变）' : 'API Key / Bearer Token（可选）'">
                <el-input v-model="cockpitForm.api_key" type="password" show-password autocomplete="new-password" placeholder="可选，将作为 Authorization: Bearer 发送" />
              </el-form-item>
              <div class="option-panel" style="margin: 0 0 12px">
                <el-checkbox v-model="cockpitForm.include_sensitive">推送时附带密码与 2FA 密钥备注</el-checkbox>
                <el-checkbox v-model="cockpitForm.enabled">提取成功后自动上传到 Cockpit</el-checkbox>
              </div>
              <div class="export-actions">
                <el-button type="primary" native-type="submit" :loading="intSaving">保存 Cockpit 配置</el-button>
                <el-button :loading="uploadingTarget === 'stored:cockpit'" @click="uploadAllStoredToTarget('cockpit')">一键推送全站到 Cockpit</el-button>
                <el-button plain :icon="Download" :loading="exporting" @click="quickExportStored('cockpit')">导出全站 Cockpit JSON</el-button>
              </div>
            </el-form>
          </section>

          <section class="console-card tool-card" v-loading="intLoading">
            <h3>邮箱验证码自动轮询（兼容 gpt-token-extractor 邮件 API）</h3>
            <p class="dim">启用后，遇到 OpenAI 邮箱一次性验证码且邮箱域名命中下方列表时，后台自动轮询 <code>/admin/mails?limit=50</code> 提取 6 位验证码并自动提交（仍可随时手动输入覆盖）。</p>
            <el-form label-position="top" @submit.prevent="saveIntegration('mail')">
              <el-form-item label="Mail API 地址">
                <el-input v-model="mailForm.base_url" placeholder="https://your-mail-api.example.com" autocomplete="off" />
              </el-form-item>
              <el-form-item :label="mailForm.has_key ? 'Admin Key（已加密保存，留空保持不变）' : 'Admin Key（x-admin-auth）'">
                <el-input v-model="mailForm.admin_key" type="password" show-password autocomplete="new-password" placeholder="输入邮件 API 管理密钥" />
              </el-form-item>
              <el-form-item label="自动接码邮箱域名（逗号分隔，留空表示匹配全部邮箱）">
                <el-input v-model="mailForm.domains_text" placeholder="example.com, your-domain.xyz" autocomplete="off" />
              </el-form-item>
              <el-checkbox v-model="mailForm.enabled" style="margin-bottom: 12px">启用邮箱 API 自动轮询验证码</el-checkbox>
              <div>
                <el-button type="primary" native-type="submit" :loading="intSaving">保存邮箱接码配置</el-button>
              </div>
            </el-form>
          </section>

          <section class="console-card tool-card" v-loading="intLoading">
            <h3>手机短信接码配置（chataiapi.online/sms）</h3>
            <p class="dim">支持 <code>chataiapi.online/sms/api-portal</code> 的批量 API Key（Bearer 认证）以及 <code>SMS-</code> 网页单次卡密。加密保存后，在「提取配置」页勾选「开启自动手机号接码」即可直接复用，无需每次重复粘贴密钥。</p>
            <el-form label-position="top" @submit.prevent="saveIntegration('sms')">
              <el-form-item label="接码服务地址">
                <el-input v-model="smsForm.base_url" placeholder="https://chataiapi.online" autocomplete="off" />
              </el-form-item>
              <el-form-item :label="smsForm.has_key ? '接码密钥（已加密保存，留空保持不变）' : '接码密钥（API Key 或 SMS- 网页卡密）'">
                <el-input v-model="smsForm.api_key" type="password" show-password autocomplete="new-password" placeholder="粘贴 API Key 或 SMS- 网页卡密" />
              </el-form-item>
              <el-form-item label="默认接码渠道">
                <el-select v-model="smsForm.country" style="width: 100%">
                  <el-option value="187" label="美国渠道（默认，自动轮换）" />
                  <el-option value="custom" label="美国备选号池" />
                </el-select>
              </el-form-item>
              <div class="export-actions">
                <el-button type="primary" native-type="submit" :loading="intSaving">保存短信接码配置</el-button>
                <el-button :loading="smsBalanceLoading" @click="checkSMSBalance(false)">查询额度 / 测试连接</el-button>
              </div>
            </el-form>
          </section>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- Live Job Monitor & Export Output -->
    <section v-if="activeJob" class="console-card job-panel" aria-live="polite">
      <div class="job-head">
        <div class="job-title">
          <h3>当前任务 · {{ activeJob.mode === 'extract' ? '提取配置' : '一次登录换绑 2FA 并提取配置' }}</h3>
          <el-tag :type="statusTagType(activeJob.status)">{{ statusLabels[activeJob.status] || activeJob.status }}</el-tag>
          <span class="dim">成功 {{ activeJob.succeeded }} / {{ activeJob.total }}</span>
        </div>
        <div class="export-actions">
          <el-button
            v-if="activeJob.has_active_session && activeJob.status !== 'waiting_human'"
            size="small"
            plain
            @click="showLiveScreen = !showLiveScreen"
          >{{ showLiveScreen ? '隐藏实时画面' : '查看实时画面' }}</el-button>
          <el-button
            v-if="activeJob.has_live_session && !jobActive"
            type="warning"
            size="small"
            :icon="Key"
            :loading="rotatingLive"
            @click="rotateInCurrentSession"
          >同会话换绑 2FA（免重登）</el-button>
          <el-button v-if="jobActive" type="danger" plain size="small" @click="cancelJob">取消任务</el-button>
          <el-button v-else :icon="Delete" size="small" @click="clearJob">结束会话并清除结果</el-button>
        </div>
      </div>

      <el-progress
        v-if="typeof activeJob.progress === 'number'"
        :percentage="activeJob.progress"
        :status="activeJob.status === 'completed' ? 'success' : activeJob.status === 'failed' ? 'exception' : undefined"
        style="margin-bottom: 14px"
      />

      <el-alert v-if="pollError" type="warning" show-icon :closable="false" style="margin-bottom: 12px">
        <template #title>
          <div class="export-actions">
            <span>{{ pollError }}</span>
            <el-button v-if="jobActive" size="small" type="primary" plain @click="resumePolling">恢复轮询</el-button>
          </div>
        </template>
      </el-alert>

      <el-alert
        v-if="activeJob.status === 'waiting_human'"
        type="warning"
        show-icon
        :closable="false"
        :title="activeJob.prompt || '检测到人机验证，请在下方远程浏览器画面中手动点击完成后自动继续。'"
        style="margin-bottom: 12px"
      />
      <CodexRemoteScreen
        v-if="activeJob.status === 'waiting_human' || (showLiveScreen && activeJob.has_active_session)"
        :job-id="activeJob.id"
        :active="true"
      />

      <div v-if="activeJob.status === 'waiting_email_code'" class="otp-box">
        <el-alert type="warning" show-icon :closable="false" :title="activeJob.prompt || 'OpenAI 要求输入验证码'" />
        <div class="inline-row" style="margin-top: 10px">
          <el-input v-model="manualCode" aria-label="输入验证码" placeholder="输入 6 位验证码（邮箱或短信，自动接码时可手动覆盖）" maxlength="12" @keyup.enter="sendInteractiveCode" />
          <el-button type="primary" :loading="submittingCode" :disabled="!manualCode.trim()" @click="sendInteractiveCode">提交验证码</el-button>
        </div>
      </div>

      <el-table :data="activeJob.results" size="small" style="margin-bottom: 16px">
        <el-table-column prop="email" label="GPT 邮箱" min-width="180" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTagType(row.status)">{{ statusLabels[row.status] || row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="step" label="当前步骤" min-width="150" />
        <el-table-column prop="chatgpt_account_id" label="Account ID" min-width="140" show-overflow-tooltip />
        <el-table-column prop="message" label="说明" min-width="180" show-overflow-tooltip />
        <el-table-column label="快捷操作" min-width="220">
          <template #default="{ row }">
            <div class="export-actions">
              <el-button
                v-if="row.refresh_token"
                type="primary"
                link
                size="small"
                @click="copyText(row.refresh_token, 'Refresh Token (RT)')"
              >复制 RT</el-button>
              <el-button
                v-if="row.cpa_json"
                link
                size="small"
                @click="downloadJson(row.cpa_json, row.cpa_filename || `codex-${row.email}-plus.json`)"
              >下载 CPA</el-button>
              <el-button
                v-if="row.refresh_token"
                type="warning"
                link
                size="small"
                :loading="uploadingTarget === `sub2api:${row.email}`"
                @click="uploadJobToTarget('sub2api', row.email)"
              >推 Sub2API</el-button>
              <el-button
                v-if="row.cpa_json"
                type="success"
                link
                size="small"
                :loading="uploadingTarget === `cpa:${row.email}`"
                @click="uploadJobToTarget('cpa', row.email)"
              >推 CPA</el-button>
              <el-button
                v-if="row.cpa_json"
                type="primary"
                link
                size="small"
                :loading="uploadingTarget === `cockpit:${row.email}`"
                @click="uploadJobToTarget('cockpit', row.email)"
              >推 Cockpit</el-button>
              <el-button
                v-if="activeJob.has_live_session && row.status === 'success' && !row.new_totp_secret"
                type="primary"
                link
                size="small"
                :loading="rotatingLive"
                @click="rotateInCurrentSession"
              >同会话换 2FA</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>

      <!-- Rotated 2FA Cards -->
      <div
        v-for="res in activeJob.results.filter(r => r.new_totp_secret)"
        :key="res.email"
        :class="['new-2fa-card', { 'new-2fa-card-warn': res.vault_saved === false }]"
      >
        <div class="new-2fa-info">
          <h4 v-if="res.vault_saved === false">警告：新 GPT 2FA 已在外部生效，但回写加密库失败（{{ res.email }}）</h4>
          <h4 v-else-if="res.vault_saved === true">新 GPT 2FA 密钥已生效并自动回写加密库（{{ res.email }}）</h4>
          <h4 v-else>新 GPT 2FA 密钥（{{ res.email }}）</h4>
          <p v-if="res.vault_saved === false" class="warn-text">
            请立即复制保存下方新密钥！回写失败原因：{{ res.vault_error || '数据库写入失败' }}
          </p>
          <p v-else-if="hasCockpitSyncedSecret(res)" class="dim">已同步更新到「GPT 2FA 管理」与下方 Cockpit Tools 配置，可直接复制新密钥或上方 6 位动态码。</p>
          <p v-else class="dim">新 2FA 密钥已生效并在原有卡片上更新，可直接复制新密钥或上方 6 位动态码（未写入该账号的 Cockpit 配置）。</p>
          <div class="secret-line">
            <code>{{ res.new_totp_secret }}</code>
            <el-tag v-if="res.new_totp_code" type="success" size="large" style="font-family: ui-monospace, monospace; font-size: 16px; letter-spacing: 2px; cursor: pointer" title="点击复制新 6 位验证码" @click="copyText(res.new_totp_code || '', '新 6 位验证码')">
              {{ res.new_totp_code }}
            </el-tag>
            <el-button size="small" :icon="CopyDocument" @click="copyText(res.new_totp_secret || '', '新 2FA 密钥')">复制新密钥</el-button>
            <el-button size="small" :icon="Key" @click="checkTOTP(res.new_totp_secret || '', res.email)">刷新 6 位码</el-button>
            <el-button v-if="res.vault_saved === true" size="small" type="primary" plain @click="router.push('/gpt-2fa')">去 2FA 管理查看</el-button>
          </div>
          <div v-if="res.recovery_code" class="secret-line" style="margin-top: 8px">
            <span>恢复码：</span>
            <code>{{ res.recovery_code }}</code>
            <el-button size="small" :icon="CopyDocument" @click="copyText(res.recovery_code || '', '恢复码')">复制恢复码</el-button>
          </div>
        </div>
      </div>

      <!-- Ready-to-Import Sub2API & Cockpit Tools JSON -->
      <div v-if="activeJob.sub2api_json || activeJob.cockpit_json" class="exports-grid">
        <div v-if="activeJob.sub2api_json" class="export-block">
          <div class="export-head">
            <div>
              <strong>Sub2API 导入配置（sub2api-data v1）</strong>
              <div class="dim">在 Sub2API 管理后台「账号管理 → 导入数据」直接导入使用</div>
            </div>
            <div class="export-actions">
              <el-button size="small" type="primary" :icon="CopyDocument" @click="copyText(activeJob.sub2api_json || '', 'Sub2API 配置')">复制</el-button>
              <el-button size="small" :icon="Download" @click="downloadJson(activeJob.sub2api_json || '', 'sub2api-gpt-accounts.json')">下载</el-button>
            </div>
          </div>
          <el-input :model-value="activeJob.sub2api_json" type="textarea" :rows="8" readonly class="mono-textarea" />
        </div>

        <div v-if="activeJob.cockpit_json" class="export-block">
          <div class="export-head">
            <div>
              <strong>Cockpit Tools 导入配置（cockpit_tools）</strong>
              <div class="dim">在 Cockpit Tools「添加账号 → JSON 导入」直接导入使用</div>
            </div>
            <div class="export-actions">
              <el-button
                size="small"
                type="primary"
                plain
                :icon="Upload"
                :loading="uploadingTarget === 'cockpit:all'"
                @click="uploadJobToTarget('cockpit')"
              >一键推送 Cockpit</el-button>
              <el-button size="small" type="primary" :icon="CopyDocument" @click="copyText(activeJob.cockpit_json || '', 'Cockpit Tools 配置')">复制</el-button>
              <el-button size="small" :icon="Download" @click="downloadJson(activeJob.cockpit_json || '', 'cockpit-tools-gpt-accounts.json')">下载</el-button>
            </div>
          </div>
          <el-input :model-value="activeJob.cockpit_json" type="textarea" :rows="8" readonly class="mono-textarea" />
        </div>
      </div>

      <div v-if="activeJob.cpa_json" class="export-block" style="margin-top: 12px">
        <div class="export-head">
          <div>
            <strong>CPA 凭证格式（codex-邮箱-plus.json）</strong>
            <div class="dim">兼容 gpt-token-extractor 与 CLI Proxy API，支持一键推送至 CPA / Sub2API</div>
          </div>
          <div class="export-actions">
            <el-button
              type="warning"
              size="small"
              :icon="Upload"
              :loading="uploadingTarget === 'sub2api:all'"
              @click="uploadJobToTarget('sub2api')"
            >一键推送 Sub2API</el-button>
            <el-button
              type="success"
              size="small"
              :icon="Upload"
              :loading="uploadingTarget === 'cpa:all'"
              @click="uploadJobToTarget('cpa')"
            >一键推送 CPA</el-button>
            <el-button size="small" :icon="CopyDocument" @click="copyText(activeJob.cpa_json || '', 'CPA JSON')">复制</el-button>
            <el-button
              size="small"
              :icon="Download"
              @click="downloadJson(activeJob.cpa_json || '', activeJob.results[0]?.cpa_filename || 'codex-cpa.json')"
            >下载</el-button>
          </div>
        </div>
        <el-input :model-value="activeJob.cpa_json" type="textarea" :rows="6" readonly class="mono-textarea" />
      </div>

      <div v-if="activeJob.auth_json" class="export-block" style="margin-top: 12px">
        <div class="export-head">
          <strong>Codex CLI（auth.json）</strong>
          <div class="export-actions">
            <el-button size="small" :icon="CopyDocument" @click="copyText(activeJob.auth_json || '', 'auth.json')">复制</el-button>
            <el-button size="small" :icon="Download" @click="downloadJson(activeJob.auth_json || '', 'auth.json')">下载</el-button>
          </div>
        </div>
        <el-input :model-value="activeJob.auth_json" type="textarea" :rows="5" readonly class="mono-textarea" />
      </div>

      <!-- Live Logs -->
      <details v-if="activeJob.logs.length" class="log-box" open>
        <summary>执行日志（{{ activeJob.logs.length }} 条）</summary>
        <pre class="log-pre">{{ activeJob.logs.map(l => `[${l.at}]${l.account ? ` [${l.account}]` : ''} ${l.message}`).join('\n') }}</pre>
      </details>
    </section>
  </section>
</template>

<style scoped>
.tool-card { padding: 24px 26px; }
.mode-switch { margin-bottom: 18px; }
.tool-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.inline-row { display: flex; gap: 8px; width: 100%; }
.inline-row :first-child { flex: 1 1 auto; min-width: 0; }
.option-panel {
  display: grid;
  gap: 8px;
  margin: 6px 0 20px;
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--panel-2);
  border: 1px solid var(--border-subtle);
}
.option-panel :deep(.el-checkbox) { height: auto; white-space: normal; align-items: flex-start; margin-right: 0; }
.option-panel :deep(.el-checkbox__label) { white-space: normal; line-height: 1.5; }
.sms-config-box {
  margin: -10px 0 20px;
  padding: 16px 18px;
  border-radius: 12px;
  border: 1px solid color-mix(in srgb, var(--accent) 26%, var(--border));
  background: color-mix(in srgb, var(--accent) 4%, var(--panel));
}
.sms-config-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
  font-size: 13.5px;
}
.sms-link { font-size: 12.5px; font-weight: 500; }
.action-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; padding-top: 4px; }
.transfer-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
.file-input { display: block; width: 100%; margin-bottom: 10px; }
.job-panel { margin-top: 20px; padding: 22px 24px; }
.job-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 16px; padding-bottom: 14px; border-bottom: 1px solid var(--border-subtle); }
.job-title { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.job-title h3 { margin: 0; font-size: 16px; }
.otp-box { margin-bottom: 14px; }
.exports-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin-top: 16px; }
.export-block {
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 15px 16px;
  background: var(--panel-2);
  min-width: 0;
}
.export-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 10px; }
.export-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.mono-textarea :deep(textarea) { font-family: var(--mono); font-size: 12px; line-height: 1.55; }
.new-2fa-card {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 16px 18px;
  border: 1px solid color-mix(in srgb, var(--ok) 35%, transparent);
  background: color-mix(in srgb, var(--ok) 7%, var(--panel));
  border-radius: 12px;
  margin-bottom: 16px;
}
.new-2fa-card-warn {
  border-color: color-mix(in srgb, var(--err) 40%, transparent);
  background: color-mix(in srgb, var(--err) 7%, var(--panel));
}
.warn-text { margin: 0 0 8px; color: var(--err); font-size: 13px; }
.new-2fa-info { flex: 1 1 280px; min-width: 0; }
.new-2fa-info h4 { margin: 0 0 8px; font-size: 14.5px; }
.secret-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.secret-line code {
  padding: 5px 10px;
  border-radius: 8px;
  background: var(--panel);
  border: 1px solid var(--border);
  font-family: var(--mono);
  font-size: 13px;
  overflow-wrap: anywhere;
}
.qr-img { border-radius: 10px; background: #fff; padding: 8px; border: 1px solid var(--border); box-shadow: var(--shadow-xs); flex: 0 0 auto; }
.log-box { margin-top: 16px; }
.log-box summary { cursor: pointer; font-weight: 600; font-size: 13px; color: var(--text-secondary); margin-bottom: 8px; user-select: none; }
.log-pre {
  margin: 0;
  max-height: 240px;
  overflow: auto;
  padding: 12px 14px;
  border-radius: 11px;
  background: #0f172a;
  color: #e2e8f0;
  border: 1px solid rgba(148, 163, 184, 0.16);
  font-family: var(--mono);
  font-size: 12px;
  line-height: 1.65;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

@media (max-width: 820px) {
  .tool-grid, .transfer-grid, .exports-grid { grid-template-columns: 1fr; }
}
@media (max-width: 480px) {
  .inline-row { flex-direction: column; }
  .tool-card, .job-panel { padding: 16px; }
}
</style>

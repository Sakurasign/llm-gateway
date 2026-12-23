<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ArrowDown, Cpu, Delete, Download, Edit, Grid, Hide, MoreFilled, Plus, Refresh, Search, Timer, Upload, View } from '@element-plus/icons-vue'
import {
  api,
  type CodexJobSnapshot,
  type Sub2AccountItem,
  type Sub2GroupItem
} from '../api/client'
import { protocols } from '../api/protocols'
import type { AccountProxy } from '../api/types'
import { usePersistedRef } from '../utils/prefs'
import AccountModelsModal from '../components/admin/AccountModelsModal.vue'
import AccountScheduledTestsModal from '../components/admin/AccountScheduledTestsModal.vue'
import AccountStatsModal from '../components/admin/AccountStatsModal.vue'

const route = useRoute()
const router = useRouter()

// ── State ──
const loading = ref(true)
const error = ref('')
const accounts = ref<Sub2AccountItem[]>([])
const groups = ref<Sub2GroupItem[]>([])
const proxies = ref<AccountProxy[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = usePersistedRef<number>('sub2.accounts.page_size', 20, (v): v is number => typeof v === 'number' && v > 0)
const selectedRows = ref<Sub2AccountItem[]>([])
const selectedIds = computed(() => selectedRows.value.map(r => r.id))
const togglingSchedulableId = ref<number | null>(null)
const busy = ref(false)

// ── Filters & Sort (Sub2API style) ──
const filters = reactive({
  search: '',
  platform: '',
  type: '',
  status: '',
  group: '',
  proxy_id: ''
})
const privacyMode = usePersistedRef<boolean>('sub2.accounts.privacy_mode', false, (v): v is boolean => typeof v === 'boolean')
const sortState = reactive<{ sort_by: string; sort_order: 'asc' | 'desc' }>({
  sort_by: 'name',
  sort_order: 'asc'
})

// ── Column visibility (Sub2API style, persisted) ──
const allToggleableColumns = [
  { key: 'id', label: 'ID' },
  { key: 'platform_type', label: '平台 / 类型' },
  { key: 'models', label: '支持模型' },
  { key: 'usage_window', label: '用量窗口 (5h/7d)' },
  { key: 'capacity', label: '容量' },
  { key: 'status', label: '状态' },
  { key: 'schedulable', label: '调度' },
  { key: 'today_stats', label: '今日统计' },
  { key: 'groups', label: '分组' },
  { key: 'proxy', label: '代理' },
  { key: 'priority', label: '优先级' },
  { key: 'rate_multiplier', label: '计费倍率' },
  { key: 'last_used_at', label: '最近使用' },
  { key: 'created_at', label: '创建时间' },
  { key: 'expires_at', label: '到期时间' },
  { key: 'notes', label: '备注' }
] as const

const defaultHidden = ['today_stats', 'proxy', 'notes', 'rate_multiplier', 'created_at']
const hiddenColumns = usePersistedRef<string[]>(
  'sub2.accounts.hidden_columns',
  [...defaultHidden],
  (v): v is string[] => Array.isArray(v) && v.every(i => typeof i === 'string')
)
const isColVisible = (key: string) => !hiddenColumns.value.includes(key)
function toggleCol(key: string) {
  if (hiddenColumns.value.includes(key)) {
    hiddenColumns.value = hiddenColumns.value.filter(k => k !== key)
  } else {
    hiddenColumns.value = [...hiddenColumns.value, key]
  }
}

// ── Auto refresh (Sub2API style) ──
const autoRefreshIntervals = [5, 10, 15, 30] as const
const autoRefreshEnabled = usePersistedRef<boolean>('sub2.accounts.auto_refresh', false, (v): v is boolean => typeof v === 'boolean')
const autoRefreshSeconds = usePersistedRef<number>('sub2.accounts.auto_refresh_sec', 30, (v): v is number => typeof v === 'number' && [5, 10, 15, 30].includes(v))
const autoRefreshCountdown = ref(0)
let autoRefreshTimer: ReturnType<typeof setInterval> | null = null

function restartAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer)
    autoRefreshTimer = null
  }
  if (!autoRefreshEnabled.value) {
    autoRefreshCountdown.value = 0
    return
  }
  autoRefreshCountdown.value = autoRefreshSeconds.value
  autoRefreshTimer = setInterval(() => {
    if (loading.value) return
    autoRefreshCountdown.value--
    if (autoRefreshCountdown.value <= 0) {
      autoRefreshCountdown.value = autoRefreshSeconds.value
      void loadAccounts(true)
    }
  }, 1000)
}
watch([autoRefreshEnabled, autoRefreshSeconds], restartAutoRefresh)

// ── Data Loading ──
let searchTimer: ReturnType<typeof setTimeout> | null = null
function debouncedReload() {
  if (searchTimer) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    page.value = 1
    void loadAccounts()
  }, 250)
}

async function loadMeta() {
  try {
    const [gRes, pRes] = await Promise.all([api.listAllSub2Groups(true), api.proxies()])
    groups.value = gRes.data
    proxies.value = pRes.data
  } catch {
    // Non-fatal
  }
}

async function loadAccounts(silent = false) {
  if (!silent) loading.value = true
  error.value = ''
  try {
    const res = await api.listSub2Accounts({
      page: page.value,
      page_size: pageSize.value,
      search: filters.search.trim() || undefined,
      platform: filters.platform || undefined,
      type: filters.type || undefined,
      status: filters.status || undefined,
      group: filters.group || undefined,
      proxy_id: filters.proxy_id || undefined,
      sort_by: sortState.sort_by,
      sort_order: sortState.sort_order
    })
    accounts.value = res.items || []
    total.value = res.total || 0
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    if (!silent) loading.value = false
  }
}

async function handleManualRefresh() {
  await Promise.all([loadMeta(), loadAccounts()])
  if (autoRefreshEnabled.value) autoRefreshCountdown.value = autoRefreshSeconds.value
}

function handleSortChange({ prop, order }: { prop: string | null; order: string | null }) {
  if (!prop || !order) {
    sortState.sort_by = 'name'
    sortState.sort_order = 'asc'
  } else {
    sortState.sort_by = prop
    sortState.sort_order = order === 'descending' ? 'desc' : 'asc'
  }
  page.value = 1
  void loadAccounts()
}

function handleFilterChange() {
  page.value = 1
  void loadAccounts()
}

function handlePageChange(next: number) {
  page.value = next
  void loadAccounts()
}

function handlePageSizeChange(next: number) {
  pageSize.value = next
  page.value = 1
  void loadAccounts()
}

// ── Inline Schedulable Toggle ──
async function handleToggleSchedulable(row: Sub2AccountItem, next: boolean) {
  togglingSchedulableId.value = row.id
  try {
    const updated = await api.setSub2AccountSchedulable(row.id, next)
    Object.assign(row, updated)
    ElMessage.success(next ? '已开启调度' : '已暂停调度')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    togglingSchedulableId.value = null
  }
}

// ── Bulk Actions (Sub2API style) ──
const tableRef = ref()
function clearSelection() {
  tableRef.value?.clearSelection?.()
  selectedRows.value = []
}

async function handleBulkAction(action: 'delete' | 'reset_status' | 'refresh_token' | 'refresh_usage' | 'enable_schedulable' | 'disable_schedulable') {
  if (!selectedIds.value.length || busy.value) return
  if (action === 'delete') {
    try {
      await ElMessageBox.confirm(`确定删除已选的 ${selectedIds.value.length} 个账号？此操作不可撤销。`, '批量删除账号', { type: 'warning' })
    } catch {
      return
    }
  }
  busy.value = true
  try {
    const res = await api.bulkActionSub2Accounts(selectedIds.value, action)
    const msgMap = {
      delete: '批量删除完成',
      reset_status: '批量重置状态完成',
      refresh_token: '批量刷新令牌完成',
      refresh_usage: '批量刷新额度完成',
      enable_schedulable: '已批量开启调度',
      disable_schedulable: '已批量暂停调度'
    }
    ElMessage.success(`${msgMap[action]}（成功 ${res.success}，失败 ${res.failed}）`)
    clearSelection()
    await loadAccounts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

// ── Bulk Edit Modal (Sub2API style) ──
const bulkEditDialog = ref(false)
const bulkForm = reactive({
  enableGroups: false,
  groupMode: 'replace' as 'replace' | 'add',
  groupIds: [] as number[],
  enableProxy: false,
  proxyId: 0,
  enableConcurrency: false,
  concurrency: 16,
  enablePriority: false,
  priority: 50,
  enableRate: false,
  rateMultiplier: 1,
  enableSchedulable: false,
  schedulable: true,
  enableStatus: false,
  status: 'active' as 'active' | 'inactive'
})

function openBulkEdit() {
  bulkForm.enableGroups = false
  bulkForm.groupMode = 'replace'
  bulkForm.groupIds = []
  bulkForm.enableProxy = false
  bulkForm.proxyId = 0
  bulkForm.enableConcurrency = false
  bulkForm.concurrency = 16
  bulkForm.enablePriority = false
  bulkForm.priority = 50
  bulkForm.enableRate = false
  bulkForm.rateMultiplier = 1
  bulkForm.enableSchedulable = false
  bulkForm.schedulable = true
  bulkForm.enableStatus = false
  bulkForm.status = 'active'
  bulkEditDialog.value = true
}

async function submitBulkEdit() {
  if (!selectedIds.value.length || busy.value) return
  const payload: Parameters<typeof api.bulkUpdateSub2Accounts>[0] = { account_ids: selectedIds.value }
  let changed = false
  if (bulkForm.enableGroups) {
    payload.update_groups = true
    payload.group_mode = bulkForm.groupMode
    payload.group_ids = bulkForm.groupIds
    changed = true
  }
  if (bulkForm.enableProxy) {
    if (bulkForm.proxyId <= 0) payload.clear_proxy = true
    else payload.proxy_id = bulkForm.proxyId
    changed = true
  }
  if (bulkForm.enableConcurrency) {
    payload.concurrency = bulkForm.concurrency
    changed = true
  }
  if (bulkForm.enablePriority) {
    payload.priority = bulkForm.priority
    changed = true
  }
  if (bulkForm.enableRate) {
    payload.rate_multiplier = bulkForm.rateMultiplier
    changed = true
  }
  if (bulkForm.enableSchedulable) {
    payload.schedulable = bulkForm.schedulable
    changed = true
  }
  if (bulkForm.enableStatus) {
    payload.status = bulkForm.status
    changed = true
  }
  if (!changed) {
    ElMessage.warning('请至少勾选一项要修改的配置')
    return
  }
  busy.value = true
  try {
    const res = await api.bulkUpdateSub2Accounts(payload)
    bulkEditDialog.value = false
    ElMessage.success(`批量编辑完成（成功 ${res.success}，失败 ${res.failed}）`)
    clearSelection()
    await loadAccounts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

// ── Create Account Modal (Sub2API style: OAuth / JSON Import / Custom Provider) ──
const createDialog = ref(false)
const createPlatform = ref<'openai' | 'workbuddy' | 'custom'>('openai')
const createMethod = ref<'oauth' | 'import'>('oauth')
const createRealm = ref<'cn' | 'global'>('cn')
const createForm = reactive({
  name: '',
  notes: '',
  proxy_id: 0,
  concurrency: 16,
  priority: 50,
  rate_multiplier: 1,
  group_ids: [] as number[],
  raw_json: '',
  replace: true
})
const oauthPending = ref<{ url: string; state: string; provider: string } | null>(null)
const oauthCallback = ref('')
const reauthTarget = ref<Sub2AccountItem | null>(null)

const customProtocols = ['OPENAI_CHAT', 'OPENAI_RESPONSES', 'ANTHROPIC', 'GEMINI'] as const
const customForm = reactive({
  name: '',
  protocol: 'OPENAI_CHAT' as (typeof customProtocols)[number],
  baseUrl: '',
  apiKey: '',
  upstreamModel: '',
  virtualModel: ''
})

const matchingCreateGroups = computed(() =>
  groups.value.filter(g => g.platform === createPlatform.value)
)

function openCreateDialog() {
  reauthTarget.value = null
  createPlatform.value = 'openai'
  createMethod.value = 'oauth'
  createRealm.value = 'cn'
  createForm.name = ''
  createForm.notes = ''
  createForm.proxy_id = 0
  createForm.concurrency = 16
  createForm.priority = 50
  createForm.rate_multiplier = 1
  createForm.group_ids = matchingCreateGroups.value.length ? [matchingCreateGroups.value[0].id] : []
  createForm.raw_json = ''
  createForm.replace = true
  oauthPending.value = null
  oauthCallback.value = ''
  customForm.name = ''
  customForm.baseUrl = ''
  customForm.apiKey = ''
  customForm.upstreamModel = ''
  customForm.virtualModel = ''
  createDialog.value = true
}

function openReAuthDialog(row: Sub2AccountItem) {
  reauthTarget.value = row
  createPlatform.value = row.platform === 'workbuddy' ? 'workbuddy' : 'openai'
  createMethod.value = 'oauth'
  createRealm.value = row.plan_type === 'global' ? 'global' : 'cn'
  oauthPending.value = null
  oauthCallback.value = ''
  createDialog.value = true
  void startOAuthFlow()
}

watch(createPlatform, () => {
  if (!reauthTarget.value) {
    createForm.group_ids = matchingCreateGroups.value.length ? [matchingCreateGroups.value[0].id] : []
    oauthPending.value = null
    oauthCallback.value = ''
  }
})

async function startOAuthFlow() {
  if (busy.value) return
  busy.value = true
  try {
    const res = await api.startSub2AccountOAuth({
      platform: createPlatform.value === 'custom' ? 'openai' : createPlatform.value,
      realm: createRealm.value,
      account_id: reauthTarget.value?.id
    })
    oauthPending.value = res
    oauthCallback.value = ''
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function confirmOAuthFlow() {
  if (!oauthPending.value || busy.value) return
  if (oauthPending.value.provider === 'codex_subscription' && !oauthCallback.value.trim()) {
    ElMessage.warning('请粘贴完整的 localhost:1455 回调地址')
    return
  }
  busy.value = true
  try {
    await api.confirmSub2AccountOAuth({
      state: oauthPending.value.state,
      callback: oauthCallback.value.trim(),
      account_id: reauthTarget.value?.id,
      name: reauthTarget.value ? undefined : (createForm.name.trim() || undefined),
      notes: reauthTarget.value ? undefined : (createForm.notes.trim() || undefined),
      proxy_id: reauthTarget.value ? undefined : (createForm.proxy_id || null),
      concurrency: reauthTarget.value ? undefined : createForm.concurrency,
      priority: reauthTarget.value ? undefined : createForm.priority,
      rate_multiplier: reauthTarget.value ? undefined : createForm.rate_multiplier,
      group_ids: reauthTarget.value ? undefined : createForm.group_ids
    })
    createDialog.value = false
    ElMessage.success(reauthTarget.value ? '重新授权成功' : '账号已添加')
    await Promise.all([loadMeta(), loadAccounts()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function submitCreateImport() {
  if (!createForm.raw_json.trim() || busy.value) return
  busy.value = true
  try {
    const res = await api.importSub2AccountsData({
      raw_json: createForm.raw_json,
      platform: createPlatform.value === 'custom' ? undefined : createPlatform.value,
      group_ids: createForm.group_ids,
      replace: createForm.replace,
      proxy_id: createForm.proxy_id || null,
      concurrency: createForm.concurrency,
      priority: createForm.priority,
      rate_multiplier: createForm.rate_multiplier
    })
    createDialog.value = false
    ElMessage.success(`成功导入 ${res.imported} 个账号（识别格式：${res.format}）`)
    await Promise.all([loadMeta(), loadAccounts()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function submitCustomProvider() {
  if (busy.value) return
  busy.value = true
  try {
    const { version } = await api.channels()
    await api.saveCustomProvider(version, {
      name: customForm.name.trim(),
      protocol: customForm.protocol,
      baseUrl: customForm.baseUrl.trim(),
      apiKey: customForm.apiKey.trim(),
      upstreamModel: customForm.upstreamModel.trim(),
      virtualModel: customForm.virtualModel.trim() || customForm.upstreamModel.trim()
    })
    createDialog.value = false
    ElMessage.success('自定义第三方服务商已添加到渠道管理')
    await router.push('/channels')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

// ── Edit Account Modal (Sub2API style) ──
const editDialog = ref(false)
const editingAccount = ref<Sub2AccountItem | null>(null)
const editForm = reactive({
  name: '',
  notes: '',
  enabled: true,
  schedulable: true,
  proxy_id: 0,
  concurrency: 16,
  priority: 50,
  rate_multiplier: 1,
  group_ids: [] as number[]
})
const matchingEditGroups = computed(() =>
  editingAccount.value ? groups.value.filter(g => g.platform === editingAccount.value?.platform) : []
)

function openEditDialog(row: Sub2AccountItem) {
  editingAccount.value = row
  editForm.name = row.name
  editForm.notes = row.notes || ''
  editForm.enabled = row.enabled
  editForm.schedulable = row.schedulable
  editForm.proxy_id = row.proxy_id || 0
  editForm.concurrency = row.concurrency
  editForm.priority = row.priority
  editForm.rate_multiplier = row.rate_multiplier
  editForm.group_ids = [...(row.group_ids || [])]
  editDialog.value = true
}

async function submitEditAccount() {
  if (!editingAccount.value || busy.value) return
  busy.value = true
  try {
    await api.updateSub2Account(editingAccount.value.id, {
      name: editForm.name.trim(),
      notes: editForm.notes.trim(),
      enabled: editForm.enabled,
      schedulable: editForm.schedulable,
      proxy_id: editForm.proxy_id > 0 ? editForm.proxy_id : null,
      concurrency: editForm.concurrency,
      priority: editForm.priority,
      rate_multiplier: editForm.rate_multiplier,
      group_ids: editForm.group_ids
    })
    editDialog.value = false
    ElMessage.success('账号配置已保存')
    await loadAccounts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

// ── Single Row Actions ──
async function handleDeleteAccount(row: Sub2AccountItem) {
  try {
    await ElMessageBox.confirm(`确定删除账号「${row.name}」(#${row.id})？`, '删除账号', { type: 'warning' })
  } catch {
    return
  }
  busy.value = true
  try {
    await api.deleteSub2Account(row.id)
    ElMessage.success('账号已删除')
    await loadAccounts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function handleRefreshToken(row: Sub2AccountItem) {
  busy.value = true
  try {
    const updated = await api.refreshSub2Account(row.id)
    Object.assign(row, updated)
    ElMessage.success(`账号「${row.name}」令牌已刷新`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function handleRecoverState(row: Sub2AccountItem) {
  busy.value = true
  try {
    const updated = await api.recoverSub2AccountState(row.id)
    Object.assign(row, updated)
    ElMessage.success(`账号「${row.name}」状态已恢复`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

// ── Test Connection Modal ──
const testDialog = ref(false)
const testingAccount = ref<Sub2AccountItem | null>(null)
const testModelId = ref('')
const testLoading = ref(false)
const testResult = ref<{ success: boolean; latency_ms?: number; message: string } | null>(null)

const testModelChoices = computed(() => {
  const acc = testingAccount.value
  if (!acc) return ['gpt-5.4']
  const set = new Set<string>()
  for (const m of acc.selected_models || []) set.add(m)
  for (const m of acc.discovered_models || []) if (m.id) set.add(m.id)
  if (set.size === 0) {
    if (acc.platform === 'workbuddy') {
      ;['workbuddy-auto', 'deepseek-v4.1-flash', 'glm-5.3', 'hy4flash'].forEach(m => set.add(m))
    } else {
      ;['gpt-5.4', 'gpt-5.4-mini', 'gpt-5.3-codex', 'gpt-5-codex', 'gpt-4o-mini'].forEach(m => set.add(m))
    }
  }
  return Array.from(set)
})

async function openTestDialog(row: Sub2AccountItem) {
  testingAccount.value = row
  testResult.value = null
  testModelId.value = row.selected_models?.[0] || row.discovered_models?.[0]?.id || (row.platform === 'workbuddy' ? 'workbuddy-auto' : 'gpt-5.4')
  testDialog.value = true
  await runTestConnection()
}

async function runTestConnection() {
  if (!testingAccount.value || testLoading.value) return
  testLoading.value = true
  testResult.value = null
  try {
    testResult.value = await api.testSub2Account(testingAccount.value.id, testModelId.value.trim() || undefined)
    if (testResult.value.success) void loadAccounts(true)
  } catch (e) {
    testResult.value = { success: false, message: (e as Error).message }
  } finally {
    testLoading.value = false
  }
}

// ── Account Models Modal (One-Click Fetch & Checkbox Picker) ──
const modelsDialog = ref(false)
const modelsAccount = ref<Sub2AccountItem | null>(null)

function openModelsDialog(row: Sub2AccountItem) {
  modelsAccount.value = row
  modelsDialog.value = true
}

function onModelsSaved(updated: Sub2AccountItem) {
  const target = accounts.value.find(a => a.id === updated.id)
  if (target) Object.assign(target, updated)
  if (editingAccount.value && editingAccount.value.id === updated.id) {
    Object.assign(editingAccount.value, updated)
  }
}

// ── Scheduled Tests Modal (Sub2API ScheduledTestsPanel) ──
const scheduledTestsDialog = ref(false)
const scheduledTestsAccount = ref<Sub2AccountItem | null>(null)

function openScheduledTestsDialog(row: Sub2AccountItem) {
  scheduledTestsAccount.value = row
  scheduledTestsDialog.value = true
}

// ── Account Usage Window Refresh (5h / 7d) ──
const refreshingUsageId = ref<number | null>(null)

async function handleRefreshUsage(row: Sub2AccountItem) {
  if (refreshingUsageId.value === row.id) return
  refreshingUsageId.value = row.id
  try {
    const res = await api.refreshSub2AccountUsage(row.id)
    if (res.account) {
      Object.assign(row, res.account)
    } else if (res.usage_window) {
      row.usage_window = res.usage_window
    }
    ElMessage.success(`已刷新「${row.name}」的 5h / 7d 额度窗口`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    refreshingUsageId.value = null
  }
}

function remainingPercent(usedPct?: number | null) {
  if (usedPct == null) return 100
  return Math.max(0, Math.min(100, Math.round(100 - usedPct)))
}

function usageBarColor(usedPct?: number | null) {
  const rem = remainingPercent(usedPct)
  if (rem <= 20) return '#ef4444'
  if (rem <= 50) return '#f59e0b'
  return '#22c55e'
}

function usagePctClass(usedPct?: number | null) {
  const rem = remainingPercent(usedPct)
  if (rem <= 20) return 'uw-pct-danger'
  if (rem <= 50) return 'uw-pct-warn'
  return 'uw-pct-ok'
}

function formatCompactCount(n: number) {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`
  return String(n)
}

function formatCompactUsd(micro: number) {
  const usd = micro / 1_000_000
  if (usd > 0 && usd < 0.01) return `$${usd.toFixed(4)}`
  return `$${usd.toFixed(2)}`
}

function estimatedSevenDayTotalUsd(usedPct?: number | null, costMicro?: number) {
  if (!usedPct || usedPct <= 0 || !costMicro || costMicro <= 0) return null
  const est = (costMicro / 1_000_000) / (usedPct / 100)
  return Number.isFinite(est) && est > 0 ? `$${est.toFixed(2)}` : null
}

function formatResetShort(iso?: string | null) {
  if (!iso) return ''
  const secs = Math.floor((new Date(iso).getTime() - Date.now()) / 1000)
  if (secs <= 0) return '现在'
  const mins = Math.floor(secs / 60)
  const hours = Math.floor(mins / 60)
  if (hours >= 24) return `${Math.floor(hours / 24)}d ${hours % 24}h`
  if (hours > 0) return `${hours}h ${mins % 60}m`
  return `${Math.max(1, mins)}m`
}

function formatSubExpiry(iso?: string | null, unix?: number | null) {
  let ms = 0
  if (unix && unix > 0) ms = unix * 1000
  else if (iso) ms = new Date(iso).getTime()
  if (!ms || Number.isNaN(ms)) return null
  const d = new Date(ms)
  const dateStr = d.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
  const days = Math.ceil((ms - Date.now()) / 86_400_000)
  if (days <= 0) return { label: `订阅已到期 ${dateStr}`, tone: 'danger' as const }
  if (days <= 7) return { label: `订阅到期 ${dateStr}（剩${days}天）`, tone: 'warn' as const }
  return { label: `订阅到期 ${dateStr}（剩${days}天）`, tone: 'normal' as const }
}

function maskPrivateText(text?: string) {
  if (!text) return ''
  if (!privacyMode.value) return text
  const at = text.indexOf('@')
  if (at > 2) return text.slice(0, 2) + '***' + text.slice(at)
  if (text.length > 4) return text.slice(0, 2) + '***' + text.slice(-2)
  return '***'
}

// ── Account Usage Stats Modal (Sub2API Chart Modal) ──
const statsDialog = ref(false)
const statsAccount = ref<Sub2AccountItem | null>(null)

function openStatsDialog(row: Sub2AccountItem) {
  statsAccount.value = row
  statsDialog.value = true
}

// ── Data Import Modal (Sub2API style) ──
const importDialog = ref(false)
const importRawJson = ref('')
const importGroupIds = ref<number[]>([])
const importReplace = ref(true)
const importBusy = ref(false)

function openImportModal() {
  importRawJson.value = ''
  importGroupIds.value = []
  importReplace.value = true
  importDialog.value = true
}

async function readJsonFile(event: Event, target: 'create' | 'import') {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  if (file.size > 16 * 1024 * 1024) {
    ElMessage.error('文件大小不能超过 16 MB')
    return
  }
  try {
    const text = await file.text()
    if (target === 'create') createForm.raw_json = text
    else importRawJson.value = text
  } catch {
    ElMessage.error('读取文件失败')
  }
}

async function submitDataImport() {
  if (!importRawJson.value.trim() || importBusy.value) return
  importBusy.value = true
  try {
    const res = await api.importSub2AccountsData({
      raw_json: importRawJson.value,
      group_ids: importGroupIds.value,
      replace: importReplace.value
    })
    importDialog.value = false
    ElMessage.success(`成功导入 ${res.imported} 个账号（格式：${res.format}）`)
    await Promise.all([loadMeta(), loadAccounts()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    importBusy.value = false
  }
}

// ── Data Export Modal (Sub2API / Cockpit / CPA / auth.json) ──
const exportDialog = ref(false)
const exportTargetIds = ref<number[]>([])
const exportFormat = usePersistedRef<'sub2api' | 'cockpit' | 'cpa' | 'auth_json'>(
  'accounts.export_format',
  'sub2api',
  (v): v is 'sub2api' | 'cockpit' | 'cpa' | 'auth_json' => ['sub2api', 'cockpit', 'cpa', 'auth_json'].includes(String(v))
)
const exportJson = ref('')
const exportLoading = ref(false)

async function openExportModal(ids: number[] = []) {
  exportTargetIds.value = ids
  exportJson.value = ''
  exportDialog.value = true
  await loadExportJson()
}

async function loadExportJson() {
  exportLoading.value = true
  try {
    const res = await api.exportCodexAccounts(exportFormat.value, exportTargetIds.value)
    exportJson.value = res.json
  } catch (e) {
    exportJson.value = ''
    ElMessage.error((e as Error).message)
  } finally {
    exportLoading.value = false
  }
}

// ── 2FA Rotation Modal (Sakura integrated feature) ──
const rotateDialog = ref(false)
const rotateForm = reactive({ email: '', password: '', totp_secret: '', proxy: '', show_browser: true, include_sensitive: false })
const rotateJob = ref<CodexJobSnapshot | null>(null)
const rotateBusy = ref(false)
let rotateTimer: ReturnType<typeof setTimeout> | null = null
let rotateEpoch = 0

function stopRotatePoll() {
  rotateEpoch++
  if (rotateTimer !== null) {
    clearTimeout(rotateTimer)
    rotateTimer = null
  }
}
function openRotateModal(row?: Sub2AccountItem) {
  stopRotatePoll()
  rotateForm.email = row?.email || ''
  rotateForm.password = ''
  rotateForm.totp_secret = ''
  rotateForm.proxy = ''
  rotateForm.show_browser = true
  rotateForm.include_sensitive = false
  rotateJob.value = null
  rotateDialog.value = true
}
async function startRotate() {
  if (rotateBusy.value || !rotateForm.email.trim() || !rotateForm.password) return
  rotateBusy.value = true
  try {
    const snap = await api.createCodexJob({
      mode: 'rotate_and_extract',
      accounts: [{ email: rotateForm.email.trim(), password: rotateForm.password, totp_secret: rotateForm.totp_secret.trim() }],
      proxy: rotateForm.proxy.trim(),
      headless: !rotateForm.show_browser,
      include_sensitive: rotateForm.include_sensitive
    })
    rotateJob.value = snap
    stopRotatePoll()
    const epoch = rotateEpoch
    const poll = () => {
      rotateTimer = setTimeout(async () => {
        if (epoch !== rotateEpoch) return
        try {
          const next = await api.getCodexJob(snap.id)
          if (epoch !== rotateEpoch || rotateJob.value?.id !== snap.id) return
          rotateJob.value = next
          if (['running', 'waiting_human', 'waiting_email_code'].includes(next.status)) {
            poll()
          } else {
            stopRotatePoll()
            void loadAccounts(true)
          }
        } catch {
          if (epoch === rotateEpoch) stopRotatePoll()
        }
      }, 1200)
    }
    poll()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    rotateBusy.value = false
  }
}
async function closeRotate() {
  stopRotatePoll()
  rotateForm.password = ''
  rotateForm.totp_secret = ''
  if (rotateJob.value) {
    const id = rotateJob.value.id
    rotateJob.value = null
    try { await api.clearCodexJob(id) } catch {}
  }
}

// ── Formatters ──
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

function formatDateTime(iso?: string | null) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString('zh-CN', { hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

function formatRelativeTime(iso?: string | null) {
  if (!iso) return '—'
  const diff = Math.floor((Date.now() - new Date(iso).getTime()) / 1000)
  if (diff < 0) return '刚刚'
  if (diff < 60) return '刚刚'
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
  if (diff < 2592000) return `${Math.floor(diff / 86400)} 天前`
  return formatDateTime(iso)
}

function formatCountdown(iso?: string | null) {
  if (!iso) return ''
  const secs = Math.max(0, Math.floor((new Date(iso).getTime() - Date.now()) / 1000))
  if (secs <= 0) return '即将恢复'
  if (secs < 60) return `${secs}s 后恢复`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m 后恢复`
  return `${Math.floor(mins / 60)}h ${mins % 60}m 后恢复`
}

function isExpired(row: Sub2AccountItem) {
  return row.expires_at_unix > 0 && row.expires_at_unix * 1000 <= Date.now()
}

function formatUsd(micro: number) {
  return `$${(micro / 1_000_000).toFixed(4)}`
}

function platformLabel(platform: string) {
  if (platform === 'openai') return 'OpenAI'
  if (platform === 'workbuddy') return 'WorkBuddy'
  return platform
}

function planLabel(row: Sub2AccountItem) {
  if (!row.plan_type) return ''
  const map: Record<string, string> = { cn: '国内站', global: '国际站', plus: 'Plus', pro: 'Pro', team: 'Team', free: 'Free' }
  return map[row.plan_type.toLowerCase()] || row.plan_type
}

function statusBadge(row: Sub2AccountItem): { text: string; type: 'success' | 'warning' | 'danger' | 'info' } {
  if (row.status === 'error') return { text: '异常', type: 'danger' }
  if (row.status === 'rate_limited') return { text: '限流中', type: 'warning' }
  if (row.status === 'inactive') return { text: '已停用', type: 'info' }
  if (row.status === 'expired') return { text: '已过期', type: 'warning' }
  if (!row.schedulable) return { text: '暂停调度', type: 'info' }
  return { text: '正常', type: 'success' }
}

function capacityClass(row: Sub2AccountItem) {
  if (row.current_concurrency >= row.concurrency) return 'cap-full'
  if (row.current_concurrency > 0) return 'cap-busy'
  return 'cap-idle'
}

onMounted(async () => {
  if (typeof route.query.group === 'string' && route.query.group.trim()) {
    filters.group = route.query.group.trim()
  }
  await Promise.all([loadMeta(), loadAccounts()])
  restartAutoRefresh()
})
onUnmounted(() => {
  if (autoRefreshTimer) clearInterval(autoRefreshTimer)
  if (searchTimer) clearTimeout(searchTimer)
  stopRotatePoll()
})
</script>

<template>
  <section class="workspace-page" aria-labelledby="accounts-heading">
    <div class="page-heading">
      <div>
        <h1 id="accounts-heading">账号管理</h1>
        <p>管理上游账号凭据、并发容量、优先级、代理、分组归属与调度状态。</p>
      </div>
    </div>

    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />

    <div class="panel">
      <!-- Sub2API style filter & action bar -->
      <div class="sub2-toolbar">
        <div class="sub2-filters">
          <el-input
            v-model="filters.search"
            placeholder="搜索账号名称、邮箱、备注或 ID"
            :prefix-icon="Search"
            clearable
            class="filter-search"
            @input="debouncedReload"
          />
          <el-select v-model="filters.platform" placeholder="全部平台" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="OpenAI (Codex)" value="openai" />
            <el-option label="WorkBuddy" value="workbuddy" />
          </el-select>
          <el-select v-model="filters.type" placeholder="全部类型" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="OAuth" value="oauth" />
            <el-option label="API Key" value="apikey" />
          </el-select>
          <el-select v-model="filters.status" placeholder="全部状态" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="正常" value="active" />
            <el-option label="已停用" value="inactive" />
            <el-option label="异常" value="error" />
            <el-option label="限流中" value="rate_limited" />
            <el-option label="已过期" value="expired" />
            <el-option label="暂停调度" value="unschedulable" />
          </el-select>
          <el-select v-model="filters.group" placeholder="全部分组" clearable filterable class="filter-select" @change="handleFilterChange">
            <el-option label="未分组" value="ungrouped" />
            <el-option v-for="g in groups" :key="g.id" :label="g.name" :value="String(g.id)" />
          </el-select>
          <el-select v-model="filters.proxy_id" placeholder="全部代理" clearable filterable class="filter-select" @change="handleFilterChange">
            <el-option label="直连（无代理）" value="none" />
            <el-option v-for="p in proxies" :key="p.id" :label="p.name" :value="String(p.id)" />
          </el-select>
        </div>

        <div class="sub2-actions">
          <el-tooltip :content="privacyMode ? '关闭隐私模式（显示完整邮箱）' : '开启隐私模式（隐藏邮箱）'" placement="top">
            <el-button :icon="privacyMode ? Hide : View" :type="privacyMode ? 'primary' : 'default'" plain @click="privacyMode = !privacyMode" />
          </el-tooltip>
          <el-button :icon="Refresh" :loading="loading" title="刷新" @click="handleManualRefresh" />

          <!-- Auto refresh dropdown -->
          <el-popover placement="bottom-end" trigger="click" :width="210">
            <template #reference>
              <el-button>
                <el-icon :class="{ 'is-loading': autoRefreshEnabled }" style="margin-right: 4px"><Refresh /></el-icon>
                {{ autoRefreshEnabled ? `自动刷新 (${autoRefreshCountdown}s)` : '自动刷新' }}
              </el-button>
            </template>
            <div class="popover-menu">
              <div class="popover-row">
                <span>启用自动刷新</span>
                <el-switch v-model="autoRefreshEnabled" size="small" />
              </div>
              <div class="popover-divider" />
              <div class="popover-title">刷新间隔</div>
              <div
                v-for="sec in autoRefreshIntervals"
                :key="sec"
                class="popover-item"
                :class="{ active: autoRefreshSeconds === sec }"
                @click="autoRefreshSeconds = sec"
              >
                <span>每 {{ sec }} 秒</span>
                <span v-if="autoRefreshSeconds === sec">✓</span>
              </div>
            </div>
          </el-popover>

          <!-- More actions + Column settings dropdown (Sub2API style) -->
          <el-popover placement="bottom-end" trigger="click" :width="240">
            <template #reference>
              <el-button>
                更多操作
                <el-icon style="margin-left: 4px"><ArrowDown /></el-icon>
              </el-button>
            </template>
            <div class="popover-menu">
              <div class="popover-title">数据操作</div>
              <button type="button" class="popover-btn" @click="openImportModal">
                <el-icon><Upload /></el-icon><span>数据导入 (Sub2 / Cockpit / CPA)</span>
              </button>
              <button type="button" class="popover-btn" @click="openExportModal(selectedIds)">
                <el-icon><Download /></el-icon>
                <span>{{ selectedIds.length ? `导出选中 (${selectedIds.length})` : '数据导出' }}</span>
              </button>
              <div class="popover-divider" />
              <div class="popover-title">工具</div>
              <button type="button" class="popover-btn" @click="router.push('/codex-tools')">
                <el-icon><Plus /></el-icon><span>GPT 账号自动提号 / 换 2FA</span>
              </button>
              <div class="popover-divider" />
              <div class="popover-title"><el-icon style="vertical-align: -2px; margin-right: 4px"><Grid /></el-icon>显示列设置</div>
              <div class="col-toggle-list">
                <el-checkbox
                  v-for="col in allToggleableColumns"
                  :key="col.key"
                  :model-value="isColVisible(col.key)"
                  @change="toggleCol(col.key)"
                >
                  {{ col.label }}
                </el-checkbox>
              </div>
            </div>
          </el-popover>

          <el-button type="primary" :icon="Plus" @click="openCreateDialog">添加账号</el-button>
        </div>
      </div>

      <!-- Sub2API Bulk Actions Bar -->
      <div v-if="selectedIds.length > 0" class="sub2-bulk-bar">
        <div class="bulk-left">
          <strong>已选 {{ selectedIds.length }} 项</strong>
          <el-button link type="primary" size="small" @click="clearSelection">清空选择</el-button>
        </div>
        <div class="bulk-right">
          <el-button size="small" type="danger" plain :loading="busy" @click="handleBulkAction('delete')">删除</el-button>
          <el-button size="small" :loading="busy" @click="handleBulkAction('reset_status')">重置状态</el-button>
          <el-button size="small" :loading="busy" @click="handleBulkAction('refresh_token')">刷新令牌</el-button>
          <el-button size="small" :loading="busy" @click="handleBulkAction('refresh_usage')">刷新额度</el-button>
          <el-button size="small" type="success" plain :loading="busy" @click="handleBulkAction('enable_schedulable')">开启调度</el-button>
          <el-button size="small" type="warning" plain :loading="busy" @click="handleBulkAction('disable_schedulable')">暂停调度</el-button>
          <el-button size="small" type="primary" :disabled="busy" @click="openBulkEdit">批量编辑</el-button>
        </div>
      </div>

      <!-- Sub2API Accounts Table -->
      <el-table
        ref="tableRef"
        v-loading="loading"
        :data="accounts"
        row-key="id"
        class="sub2-table"
        empty-text="暂无账号，点击右上角「添加账号」或通过「数据导入」接入"
        @sort-change="handleSortChange"
        @selection-change="selectedRows = $event"
      >
        <el-table-column type="selection" width="44" />

        <el-table-column label="名称" prop="name" sortable="custom" min-width="190">
          <template #default="{ row }">
            <div class="cell-name">
              <strong class="name-title">{{ maskPrivateText(row.name) }}</strong>
              <span v-if="row.email && row.email !== row.name" class="name-sub" :title="privacyMode ? '' : row.email">{{ maskPrivateText(row.email) }}</span>
              <span v-else-if="row.identity && row.identity !== row.name" class="name-sub mono" :title="privacyMode ? '' : row.identity">{{ maskPrivateText(row.identity) }}</span>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('id')" label="ID" prop="id" sortable="custom" width="74">
          <template #default="{ row }"><span class="mono dim">#{{ row.id }}</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('platform_type')" label="平台 / 类型" min-width="155">
          <template #default="{ row }">
            <div class="platform-badges">
              <span class="plat-pill" :class="row.platform === 'openai' ? 'plat-openai' : 'plat-workbuddy'">
                {{ platformLabel(row.platform) }}
              </span>
              <span class="type-pill">{{ row.type === 'apikey' ? 'API Key' : 'OAuth' }}</span>
              <span v-if="planLabel(row)" class="plan-pill">{{ planLabel(row) }}</span>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('models')" label="支持模型" min-width="185">
          <template #default="{ row }">
            <div class="acct-models-cell" @click="openModelsDialog(row)" title="点击配置模型 / 一键获取订阅模型">
              <template v-if="row.selected_models?.length">
                <el-tag v-for="m in row.selected_models.slice(0, 2)" :key="m" size="small" effect="plain" class="mono">
                  {{ m }}
                </el-tag>
                <el-tag v-if="row.selected_models.length > 2" size="small" type="primary" effect="light">
                  +{{ row.selected_models.length - 2 }}
                </el-tag>
              </template>
              <template v-else>
                <span class="models-unset-chip">
                  <el-icon><Cpu /></el-icon>
                  默认全量 · 点此挑选
                </span>
              </template>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('usage_window')" label="用量窗口 (5h/7d)" min-width="235">
          <template #default="{ row }">
            <div v-if="row.platform === 'openai'" class="usage-win-cell">
              <div v-if="row.usage_window && (row.usage_window.five_hour_used_percent != null || row.usage_window.seven_day_used_percent != null)" class="usage-bars">
                <!-- 5h window (Sub2API style: stats pills above progress bar + green->amber->red remaining bar + inline reset) -->
                <div v-if="row.usage_window.five_hour_used_percent != null" class="uw-block">
                  <div
                    v-if="row.usage_window.five_hour_stats && (row.usage_window.five_hour_stats.requests > 0 || row.usage_window.five_hour_stats.tokens > 0 || row.usage_window.five_hour_stats.cost_micro > 0)"
                    class="uw-stats-row"
                  >
                    <span class="uw-pill">{{ formatCompactCount(row.usage_window.five_hour_stats.requests) }} req</span>
                    <span class="uw-pill">{{ formatCompactCount(row.usage_window.five_hour_stats.tokens) }}</span>
                    <span class="uw-pill uw-pill-cost">{{ formatCompactUsd(row.usage_window.five_hour_stats.cost_micro) }}</span>
                  </div>
                  <div class="uw-row">
                    <span class="uw-badge uw-badge-5h">5h</span>
                    <div class="uw-track">
                      <div
                        class="uw-fill"
                        :style="{
                          width: remainingPercent(row.usage_window.five_hour_used_percent) + '%',
                          background: usageBarColor(row.usage_window.five_hour_used_percent)
                        }"
                      />
                    </div>
                    <span class="uw-pct mono" :class="usagePctClass(row.usage_window.five_hour_used_percent)">
                      {{ remainingPercent(row.usage_window.five_hour_used_percent) }}%
                    </span>
                    <span v-if="row.usage_window.five_hour_reset_at" class="uw-reset-inline">
                      {{ formatResetShort(row.usage_window.five_hour_reset_at) }}
                    </span>
                  </div>
                </div>

                <!-- 7d window -->
                <div v-if="row.usage_window.seven_day_used_percent != null" class="uw-block">
                  <div
                    v-if="row.usage_window.seven_day_stats && (row.usage_window.seven_day_stats.requests > 0 || row.usage_window.seven_day_stats.tokens > 0 || row.usage_window.seven_day_stats.cost_micro > 0)"
                    class="uw-stats-row"
                  >
                    <span class="uw-pill">{{ formatCompactCount(row.usage_window.seven_day_stats.requests) }} req</span>
                    <span class="uw-pill">{{ formatCompactCount(row.usage_window.seven_day_stats.tokens) }}</span>
                    <span class="uw-pill uw-pill-cost">{{ formatCompactUsd(row.usage_window.seven_day_stats.cost_micro) }}</span>
                    <span
                      v-if="estimatedSevenDayTotalUsd(row.usage_window.seven_day_used_percent, row.usage_window.seven_day_stats.cost_micro)"
                      class="uw-pill uw-pill-est"
                      title="按当前 7d 消耗占比估算的满额价值"
                    >
                      ≈ {{ estimatedSevenDayTotalUsd(row.usage_window.seven_day_used_percent, row.usage_window.seven_day_stats.cost_micro) }}
                    </span>
                  </div>
                  <div class="uw-row">
                    <span class="uw-badge uw-badge-7d">7d</span>
                    <div class="uw-track">
                      <div
                        class="uw-fill"
                        :style="{
                          width: remainingPercent(row.usage_window.seven_day_used_percent) + '%',
                          background: usageBarColor(row.usage_window.seven_day_used_percent)
                        }"
                      />
                    </div>
                    <span class="uw-pct mono" :class="usagePctClass(row.usage_window.seven_day_used_percent)">
                      {{ remainingPercent(row.usage_window.seven_day_used_percent) }}%
                    </span>
                    <span v-if="row.usage_window.seven_day_reset_at" class="uw-reset-inline">
                      {{ formatResetShort(row.usage_window.seven_day_reset_at) }}
                    </span>
                  </div>
                </div>

                <!-- Subscription expiry line -->
                <div
                  v-if="formatSubExpiry(row.subscription_expires_at || row.usage_window.subscription_expires_at, row.subscription_expires_at_unix || row.usage_window.subscription_expires_at_unix)"
                  class="uw-sub-exp"
                  :class="formatSubExpiry(row.subscription_expires_at || row.usage_window.subscription_expires_at, row.subscription_expires_at_unix || row.usage_window.subscription_expires_at_unix)?.tone"
                >
                  {{ formatSubExpiry(row.subscription_expires_at || row.usage_window.subscription_expires_at, row.subscription_expires_at_unix || row.usage_window.subscription_expires_at_unix)?.label }}
                </div>
              </div>
              <div v-else class="usage-bars">
                <span class="dim" style="font-size: 12px">未探测</span>
                <div
                  v-if="formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)"
                  class="uw-sub-exp"
                  :class="formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)?.tone"
                >
                  {{ formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)?.label }}
                </div>
              </div>
              <el-button
                link
                size="small"
                :icon="Refresh"
                :loading="refreshingUsageId === row.id"
                title="刷新 5h/7d 额度窗口与订阅到期时间"
                @click="handleRefreshUsage(row)"
              />
            </div>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('capacity')" label="容量" width="94">
          <template #default="{ row }">
            <span class="cap-badge" :class="capacityClass(row)" title="当前并发 / 并发上限">
              {{ row.current_concurrency }} / {{ row.concurrency }}
            </span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('status')" label="状态" prop="status" sortable="custom" min-width="120">
          <template #default="{ row }">
            <div class="status-cell">
              <div class="status-line">
                <el-tag size="small" :type="statusBadge(row).type" effect="light">{{ statusBadge(row).text }}</el-tag>
                <el-tooltip v-if="row.error_message" :content="row.error_message" placement="top">
                  <span class="err-dot">!</span>
                </el-tooltip>
              </div>
              <span v-if="row.status === 'rate_limited' && row.rate_limit_reset_at" class="status-sub">
                {{ formatCountdown(row.rate_limit_reset_at) }}
              </span>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('schedulable')" label="调度" prop="schedulable" sortable="custom" width="76">
          <template #default="{ row }">
            <el-switch
              :model-value="row.schedulable"
              :loading="togglingSchedulableId === row.id"
              size="small"
              :aria-label="`调度 ${row.name}`"
              @change="handleToggleSchedulable(row, Boolean($event))"
            />
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('today_stats')" label="今日统计" min-width="135">
          <template #default="{ row }">
            <div class="stats-mini">
              <span>{{ row.today_stats.requests }} 次</span>
              <span class="dim">{{ formatUsd(row.today_stats.cost_micro) }}</span>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('groups')" label="分组" min-width="150">
          <template #default="{ row }">
            <div v-if="row.groups?.length" class="group-pills">
              <el-tag v-for="g in row.groups.slice(0, 3)" :key="g.id" size="small" effect="plain">{{ g.name }}</el-tag>
              <el-popover v-if="row.groups.length > 3" trigger="click" :width="240">
                <template #reference>
                  <el-tag size="small" type="info" style="cursor: pointer">+{{ row.groups.length - 3 }}</el-tag>
                </template>
                <div class="group-pills">
                  <el-tag v-for="g in row.groups" :key="g.id" size="small" effect="plain">{{ g.name }}</el-tag>
                </div>
              </el-popover>
            </div>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('proxy')" label="代理" min-width="110">
          <template #default="{ row }">
            <span v-if="row.proxy_name">{{ row.proxy_name }}</span>
            <span v-else class="dim">直连</span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('priority')" label="优先级" prop="priority" sortable="custom" width="88">
          <template #default="{ row }"><span class="mono">{{ row.priority }}</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('rate_multiplier')" label="倍率" prop="rate_multiplier" sortable="custom" width="84">
          <template #default="{ row }"><span class="mono">{{ row.rate_multiplier }}x</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('last_used_at')" label="最近使用" prop="last_used_at" sortable="custom" min-width="105">
          <template #default="{ row }"><span class="dim">{{ formatRelativeTime(row.last_used_at) }}</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('created_at')" label="创建时间" prop="created_at" sortable="custom" min-width="145">
          <template #default="{ row }"><span class="dim">{{ formatDateTime(row.created_at) }}</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('expires_at')" label="到期时间" prop="expires_at" sortable="custom" min-width="170">
          <template #default="{ row }">
            <div class="expiry-cell">
              <div
                v-if="formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)"
                class="uw-sub-exp"
                :class="formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)?.tone"
              >
                {{ formatSubExpiry(row.subscription_expires_at, row.subscription_expires_at_unix)?.label }}
              </div>
              <span class="dim" title="OAuth 访问令牌到期时间">令牌 {{ formatDateTime(row.expires_at) }}</span>
              <el-tag v-if="isExpired(row)" size="small" type="warning" effect="light">已过期</el-tag>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('notes')" label="备注" min-width="130" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.notes">{{ row.notes }}</span>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>

        <el-table-column label="操作" width="196" fixed="right">
          <template #default="{ row }">
            <div class="row-actions">
              <el-button link type="primary" :icon="Edit" @click="openEditDialog(row)">编辑</el-button>
              <el-button link type="danger" :icon="Delete" @click="handleDeleteAccount(row)">删除</el-button>
              <el-dropdown trigger="click">
                <el-button link :icon="MoreFilled" aria-label="更多操作" />
                <template #dropdown>
                  <el-dropdown-menu>
                    <el-dropdown-item @click="openModelsDialog(row)">配置模型（一键获取）</el-dropdown-item>
                    <el-dropdown-item @click="openTestDialog(row)">测试连接</el-dropdown-item>
                    <el-dropdown-item @click="openStatsDialog(row)">用量统计</el-dropdown-item>
                    <el-dropdown-item @click="openScheduledTestsDialog(row)">
                      <el-icon style="margin-right: 4px"><Timer /></el-icon>
                      定时巡检{{ row.scheduled_test_count ? ` (${row.scheduled_test_count})` : '' }}
                    </el-dropdown-item>
                    <el-dropdown-item v-if="row.platform === 'openai'" @click="handleRefreshUsage(row)">刷新额度窗口</el-dropdown-item>
                    <el-dropdown-item divided @click="openReAuthDialog(row)">重新授权</el-dropdown-item>
                    <el-dropdown-item :disabled="!row.refreshable" @click="handleRefreshToken(row)">刷新令牌</el-dropdown-item>
                    <el-dropdown-item
                      v-if="row.status === 'error' || row.status === 'rate_limited' || !row.enabled || !row.schedulable"
                      divided
                      @click="handleRecoverState(row)"
                    >
                      恢复状态
                    </el-dropdown-item>
                    <el-dropdown-item v-if="row.platform === 'openai'" divided @click="openExportModal([row.id])">导出配置</el-dropdown-item>
                    <el-dropdown-item v-if="row.platform === 'openai'" @click="openRotateModal(row)">换绑 2FA</el-dropdown-item>
                  </el-dropdown-menu>
                </template>
              </el-dropdown>
            </div>
          </template>
        </el-table-column>
      </el-table>

      <el-pagination
        v-if="total > 0"
        v-model:current-page="page"
        v-model:page-size="pageSize"
        class="table-pagination"
        layout="total, sizes, prev, pager, next"
        :page-sizes="[20, 50, 100]"
        :total="total"
        @current-change="handlePageChange"
        @size-change="handlePageSizeChange"
      />
    </div>

    <!-- Create / Re-Auth Account Dialog -->
    <el-dialog
      v-model="createDialog"
      :title="reauthTarget ? `重新授权：${reauthTarget.name}` : '添加账号'"
      width="min(580px, 94vw)"
      destroy-on-close
    >
      <el-form label-position="top">
        <el-form-item label="平台">
          <el-select v-model="createPlatform" :disabled="Boolean(reauthTarget)" style="width: 100%">
            <el-option label="OpenAI (ChatGPT / Codex)" value="openai" />
            <el-option label="WorkBuddy" value="workbuddy" />
            <el-option v-if="!reauthTarget" label="自定义第三方服务商（API 渠道）" value="custom" />
          </el-select>
        </el-form-item>

        <template v-if="createPlatform === 'custom'">
          <div class="form-grid">
            <el-form-item label="服务商名称" required><el-input v-model="customForm.name" maxlength="64" /></el-form-item>
            <el-form-item label="协议" required>
              <el-select v-model="customForm.protocol" style="width: 100%">
                <el-option v-for="p in customProtocols" :key="p" :label="protocols[p].name" :value="p" />
              </el-select>
            </el-form-item>
          </div>
          <el-form-item label="Base URL" required><el-input v-model="customForm.baseUrl" placeholder="https://api.example.com/v1" /></el-form-item>
          <el-form-item label="上游 API Key" required><el-input v-model="customForm.apiKey" type="password" show-password autocomplete="new-password" /></el-form-item>
          <div class="form-grid">
            <el-form-item label="上游模型 ID" required><el-input v-model="customForm.upstreamModel" /></el-form-item>
            <el-form-item label="对外模型名"><el-input v-model="customForm.virtualModel" placeholder="留空与上游模型一致" /></el-form-item>
          </div>
        </template>

        <template v-else>
          <el-form-item v-if="!reauthTarget" label="接入方式">
            <el-radio-group v-model="createMethod">
              <el-radio-button value="oauth">OAuth 官方授权</el-radio-button>
              <el-radio-button value="import">导入 JSON 凭据</el-radio-button>
            </el-radio-group>
            <el-button v-if="createPlatform === 'openai'" link type="primary" style="margin-left: 12px" @click="createDialog = false; router.push('/codex-tools')">
              或前往「GPT 账号工具」账密+2FA 提号 →
            </el-button>
          </el-form-item>

          <el-form-item v-if="createPlatform === 'workbuddy' && createMethod === 'oauth'" label="站点">
            <el-radio-group v-model="createRealm" :disabled="Boolean(oauthPending)">
              <el-radio-button value="cn">国内站</el-radio-button>
              <el-radio-button value="global">国际站</el-radio-button>
            </el-radio-group>
          </el-form-item>

          <template v-if="createMethod === 'oauth'">
            <div v-if="oauthPending" class="oauth-box">
              <template v-if="oauthPending.provider === 'codex_subscription'">
                <div class="oauth-step">
                  <div class="oauth-step-head"><span class="step-num">1</span><strong>复制授权链接</strong></div>
                  <el-input :model-value="oauthPending.url" readonly>
                    <template #append>
                      <el-button @click="copyText(oauthPending.url, '授权链接')">复制链接</el-button>
                    </template>
                  </el-input>
                </div>
                <div class="oauth-step">
                  <div class="oauth-step-head"><span class="step-num">2</span><strong>在浏览器中打开链接并完成授权</strong></div>
                  <p class="form-hint" style="margin: 4px 0 0">
                    请在新标签页打开授权链接并登录 OpenAI 账号。当浏览器地址栏变为 <code>http://localhost:1455/auth/callback?code=...</code> 时表示授权完成（页面显示无法访问属正常现象，直接复制地址栏即可）。
                  </p>
                </div>
                <div class="oauth-step">
                  <div class="oauth-step-head"><span class="step-num">3</span><strong>输入授权回调链接或 Code</strong></div>
                  <el-input
                    v-model="oauthCallback"
                    type="textarea"
                    :rows="2"
                    placeholder="方式1：粘贴完整回调链接 http://localhost:1455/auth/callback?code=...&#10;方式2：直接粘贴 code 值"
                  />
                </div>
              </template>
              <template v-else>
                <p class="form-hint">在浏览器打开下方链接完成 WorkBuddy 登录后，点击「确认授权」。</p>
                <el-form-item label="授权链接">
                  <el-input :model-value="oauthPending.url" readonly>
                    <template #append>
                      <el-button @click="copyText(oauthPending.url, '授权链接')">复制</el-button>
                    </template>
                  </el-input>
                </el-form-item>
              </template>
            </div>
          </template>

          <template v-else>
            <el-form-item label="凭据 JSON（支持 Sub2API / Cockpit Tools / CPA / auth.json / WorkBuddy）" required>
              <div style="margin-bottom: 8px">
                <input type="file" accept=".json,application/json" @change="readJsonFile($event, 'create')" />
              </div>
              <el-input v-model="createForm.raw_json" type="textarea" :rows="5" placeholder="粘贴 JSON 内容或选择 .json 文件" />
            </el-form-item>
            <el-checkbox v-model="createForm.replace" style="margin-bottom: 12px">遇到相同账号时覆盖更新已有凭据</el-checkbox>
          </template>

          <template v-if="!reauthTarget">
            <div class="form-grid">
              <el-form-item v-if="createMethod === 'oauth'" label="账号名称（可选）">
                <el-input v-model="createForm.name" maxlength="128" placeholder="留空自动使用邮箱" />
              </el-form-item>
              <el-form-item label="绑定分组">
                <el-select v-model="createForm.group_ids" multiple collapse-tags collapse-tags-tooltip filterable placeholder="选择同平台分组" style="width: 100%">
                  <el-option v-for="g in matchingCreateGroups" :key="g.id" :label="g.name" :value="g.id" />
                </el-select>
              </el-form-item>
              <el-form-item label="出站代理">
                <el-select v-model="createForm.proxy_id" filterable style="width: 100%">
                  <el-option :value="0" label="直连" />
                  <el-option v-for="p in proxies" :key="p.id" :label="`${p.name} (${p.host}:${p.port})`" :value="p.id" />
                </el-select>
              </el-form-item>
              <el-form-item label="并发上限">
                <el-input-number v-model="createForm.concurrency" :min="1" :max="1000" :precision="0" style="width: 100%" />
              </el-form-item>
              <el-form-item label="优先级（越小越优先）">
                <el-input-number v-model="createForm.priority" :min="0" :max="10000" :precision="0" style="width: 100%" />
              </el-form-item>
              <el-form-item label="计费倍率">
                <el-input-number v-model="createForm.rate_multiplier" :min="0" :max="100" :step="0.1" :precision="2" style="width: 100%" />
              </el-form-item>
            </div>
            <el-form-item v-if="createMethod === 'oauth'" label="备注">
              <el-input v-model="createForm.notes" maxlength="500" placeholder="可选备注" />
            </el-form-item>
          </template>
        </template>
      </el-form>

      <template #footer>
        <el-button @click="createDialog = false">取消</el-button>
        <el-button
          v-if="createPlatform === 'custom'"
          type="primary"
          :loading="busy"
          :disabled="!customForm.name.trim() || !customForm.baseUrl.trim() || !customForm.apiKey.trim() || !customForm.upstreamModel.trim()"
          @click="submitCustomProvider"
        >
          保存服务商
        </el-button>
        <el-button
          v-else-if="createMethod === 'import'"
          type="primary"
          :loading="busy"
          :disabled="!createForm.raw_json.trim()"
          @click="submitCreateImport"
        >
          确认导入
        </el-button>
        <template v-else>
          <el-button v-if="!oauthPending" type="primary" :loading="busy" @click="startOAuthFlow">生成授权链接</el-button>
          <template v-else>
            <el-button :disabled="busy" @click="startOAuthFlow">重新生成</el-button>
            <el-button type="primary" :loading="busy" @click="confirmOAuthFlow">确认授权</el-button>
          </template>
        </template>
      </template>
    </el-dialog>

    <!-- Edit Account Modal (Sub2API style) -->
    <el-dialog v-model="editDialog" title="编辑账号" width="min(580px, 94vw)" destroy-on-close>
      <el-form label-position="top" @submit.prevent="submitEditAccount">
        <div class="form-grid">
          <el-form-item label="账号名称" required>
            <el-input v-model="editForm.name" maxlength="128" />
          </el-form-item>
          <el-form-item label="状态">
            <div style="display: flex; gap: 16px; align-items: center; height: 32px">
              <el-switch v-model="editForm.enabled" active-text="启用" inactive-text="停用" />
              <el-switch v-model="editForm.schedulable" active-text="参与调度" inactive-text="暂停调度" />
            </div>
          </el-form-item>
        </div>
        <el-form-item label="备注">
          <el-input v-model="editForm.notes" type="textarea" :rows="2" maxlength="1000" placeholder="可选备注信息" />
        </el-form-item>
        <el-form-item label="所属分组">
          <el-select v-model="editForm.group_ids" multiple filterable collapse-tags collapse-tags-tooltip placeholder="选择同平台分组" style="width: 100%">
            <el-option v-for="g in matchingEditGroups" :key="g.id" :label="g.name" :value="g.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="出站代理">
          <el-select v-model="editForm.proxy_id" filterable style="width: 100%">
            <el-option :value="0" label="直连" />
            <el-option v-for="p in proxies" :key="p.id" :label="`${p.name} · ${p.host}:${p.port}`" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="支持模型（按订阅账号独立勾选）">
          <div class="edit-models-box">
            <div class="edit-models-tags">
              <template v-if="editingAccount?.selected_models?.length">
                <el-tag v-for="m in editingAccount.selected_models.slice(0, 6)" :key="m" size="small" effect="plain" class="mono">
                  {{ m }}
                </el-tag>
                <el-tag v-if="editingAccount.selected_models.length > 6" size="small" type="info">
                  等共 {{ editingAccount.selected_models.length }} 个
                </el-tag>
              </template>
              <span v-else class="dim" style="font-size: 12.5px">尚未限定模型（默认按平台全量开放）</span>
            </div>
            <el-button
              v-if="editingAccount"
              type="primary"
              plain
              size="small"
              :icon="Cpu"
              @click="openModelsDialog(editingAccount)"
            >
              一键获取并勾选模型
            </el-button>
          </div>
        </el-form-item>
        <div class="form-grid-3">
          <el-form-item label="并发上限">
            <el-input-number v-model="editForm.concurrency" :min="1" :max="1000" :precision="0" style="width: 100%" />
          </el-form-item>
          <el-form-item label="优先级">
            <el-input-number v-model="editForm.priority" :min="0" :max="10000" :precision="0" style="width: 100%" />
          </el-form-item>
          <el-form-item label="计费倍率">
            <el-input-number v-model="editForm.rate_multiplier" :min="0" :max="100" :step="0.1" :precision="2" style="width: 100%" />
          </el-form-item>
        </div>
      </el-form>
      <template #footer>
        <el-button @click="editDialog = false">取消</el-button>
        <el-button type="primary" :loading="busy" :disabled="!editForm.name.trim()" @click="submitEditAccount">保存</el-button>
      </template>
    </el-dialog>

    <!-- Bulk Edit Modal (Sub2API style) -->
    <el-dialog v-model="bulkEditDialog" title="批量编辑账号" width="min(560px, 94vw)" destroy-on-close>
      <el-alert :title="`将批量更新已选中的 ${selectedIds.length} 个账号，仅提交已勾选的配置项。`" type="info" :closable="false" style="margin-bottom: 14px" />
      <el-form label-position="top">
        <div class="bulk-field">
          <el-checkbox v-model="bulkForm.enableGroups">修改所属分组</el-checkbox>
          <div v-if="bulkForm.enableGroups" class="bulk-sub">
            <el-radio-group v-model="bulkForm.groupMode" size="small" style="margin-bottom: 8px">
              <el-radio-button value="replace">替换分组</el-radio-button>
              <el-radio-button value="add">追加分组</el-radio-button>
            </el-radio-group>
            <el-select v-model="bulkForm.groupIds" multiple filterable placeholder="选择目标分组（仅匹配同平台账号）" style="width: 100%">
              <el-option v-for="g in groups" :key="g.id" :label="`${g.name} (${platformLabel(g.platform)})`" :value="g.id" />
            </el-select>
          </div>
        </div>
        <div class="bulk-field">
          <el-checkbox v-model="bulkForm.enableProxy">修改出站代理</el-checkbox>
          <el-select v-if="bulkForm.enableProxy" v-model="bulkForm.proxyId" filterable style="width: 100%; margin-top: 6px">
            <el-option :value="0" label="直连（清空代理）" />
            <el-option v-for="p in proxies" :key="p.id" :label="`${p.name} · ${p.host}:${p.port}`" :value="p.id" />
          </el-select>
        </div>
        <div class="form-grid">
          <div class="bulk-field">
            <el-checkbox v-model="bulkForm.enableConcurrency">修改并发上限</el-checkbox>
            <el-input-number v-if="bulkForm.enableConcurrency" v-model="bulkForm.concurrency" :min="1" :max="1000" :precision="0" style="width: 100%; margin-top: 6px" />
          </div>
          <div class="bulk-field">
            <el-checkbox v-model="bulkForm.enablePriority">修改优先级</el-checkbox>
            <el-input-number v-if="bulkForm.enablePriority" v-model="bulkForm.priority" :min="0" :max="10000" :precision="0" style="width: 100%; margin-top: 6px" />
          </div>
          <div class="bulk-field">
            <el-checkbox v-model="bulkForm.enableRate">修改计费倍率</el-checkbox>
            <el-input-number v-if="bulkForm.enableRate" v-model="bulkForm.rateMultiplier" :min="0" :max="100" :step="0.1" :precision="2" style="width: 100%; margin-top: 6px" />
          </div>
          <div class="bulk-field">
            <el-checkbox v-model="bulkForm.enableSchedulable">修改调度开关</el-checkbox>
            <div v-if="bulkForm.enableSchedulable" style="margin-top: 6px">
              <el-switch v-model="bulkForm.schedulable" active-text="开启调度" inactive-text="暂停调度" />
            </div>
          </div>
        </div>
        <div class="bulk-field">
          <el-checkbox v-model="bulkForm.enableStatus">修改启用状态</el-checkbox>
          <div v-if="bulkForm.enableStatus" style="margin-top: 6px">
            <el-radio-group v-model="bulkForm.status">
              <el-radio-button value="active">启用</el-radio-button>
              <el-radio-button value="inactive">停用</el-radio-button>
            </el-radio-group>
          </div>
        </div>
      </el-form>
      <template #footer>
        <el-button @click="bulkEditDialog = false">取消</el-button>
        <el-button type="primary" :loading="busy" @click="submitBulkEdit">应用批量编辑</el-button>
      </template>
    </el-dialog>

    <!-- Data Import Modal -->
    <el-dialog v-model="importDialog" title="数据导入" width="min(560px, 94vw)" destroy-on-close>
      <el-form label-position="top">
        <p class="form-hint">支持导入 Sub2API (`sub2api-data`)、Cockpit Tools、CPA、Codex `auth.json` 及 WorkBuddy JSON 凭据文件。</p>
        <el-form-item label="选择 JSON 文件">
          <input type="file" accept=".json,application/json" @change="readJsonFile($event, 'import')" />
        </el-form-item>
        <el-form-item label="或粘贴 JSON 内容">
          <el-input v-model="importRawJson" type="textarea" :rows="6" placeholder="粘贴完整 JSON" />
        </el-form-item>
        <el-form-item label="导入后绑定分组（可选，留空自动绑定默认分组）">
          <el-select v-model="importGroupIds" multiple filterable placeholder="选择分组" style="width: 100%">
            <el-option v-for="g in groups" :key="g.id" :label="`${g.name} (${platformLabel(g.platform)})`" :value="g.id" />
          </el-select>
        </el-form-item>
        <el-checkbox v-model="importReplace">遇到相同账号时覆盖更新已有凭据</el-checkbox>
      </el-form>
      <template #footer>
        <el-button @click="importDialog = false">取消</el-button>
        <el-button type="primary" :loading="importBusy" :disabled="!importRawJson.trim()" @click="submitDataImport">开始导入</el-button>
      </template>
    </el-dialog>

    <!-- Data Export Modal -->
    <el-dialog v-model="exportDialog" title="导出账号配置" width="min(600px, 94vw)" destroy-on-close>
      <el-form label-position="top">
        <el-form-item label="导出格式">
          <el-radio-group v-model="exportFormat" @change="loadExportJson">
            <el-radio-button value="sub2api">Sub2API</el-radio-button>
            <el-radio-button value="cockpit">Cockpit Tools</el-radio-button>
            <el-radio-button value="cpa">CPA</el-radio-button>
            <el-radio-button value="auth_json">Codex auth.json</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-input v-model="exportJson" type="textarea" :rows="10" readonly v-loading="exportLoading" />
      </el-form>
      <template #footer>
        <el-button @click="exportDialog = false">关闭</el-button>
        <el-button :disabled="!exportJson" @click="downloadJson(exportJson, `sakura-accounts-${exportFormat}.json`)">下载 JSON</el-button>
        <el-button type="primary" :disabled="!exportJson" @click="copyText(exportJson, '导出配置')">复制 JSON</el-button>
      </template>
    </el-dialog>

    <!-- Test Connection Modal (Sub2API terminal style) -->
    <el-dialog v-model="testDialog" :title="`测试账号连接：${testingAccount?.name ?? ''}`" width="min(560px, 94vw)" destroy-on-close>
      <div v-if="testingAccount" class="test-account-header">
        <div>
          <strong>{{ testingAccount.name }}</strong>
          <div class="dim" style="font-size: 12px">{{ platformLabel(testingAccount.platform) }} · {{ testingAccount.type === 'apikey' ? 'API Key' : 'OAuth' }} · #{{ testingAccount.id }}</div>
        </div>
        <el-tag size="small" :type="statusBadge(testingAccount).type">{{ statusBadge(testingAccount).text }}</el-tag>
      </div>
      <div v-if="testingAccount?.platform === 'openai'" style="display: flex; align-items: center; gap: 8px; margin-bottom: 12px">
        <span class="dim" style="font-size: 12.5px; white-space: nowrap">测试模型：</span>
        <el-select v-model="testModelId" size="small" filterable allow-create default-first-option style="flex: 1">
          <el-option v-for="m in testModelChoices" :key="m" :label="m" :value="m" />
        </el-select>
      </div>
      <div class="test-terminal">
        <div v-if="testLoading" class="term-warn">▶ 正在通过上游接口检测账号凭据与连通性...</div>
        <template v-else-if="testResult">
          <div :class="testResult.success ? 'term-ok' : 'term-err'">
            {{ testResult.success ? '✓ 连接检测通过' : '✕ 连接检测失败' }}{{ testResult.latency_ms != null ? ` (${testResult.latency_ms} ms)` : '' }}
          </div>
          <div class="term-body">{{ testResult.message }}</div>
        </template>
        <div v-else class="term-dim">点击下方「重新测试」开始检测</div>
      </div>
      <template #footer>
        <el-button @click="testDialog = false">关闭</el-button>
        <el-button type="primary" :loading="testLoading" @click="runTestConnection">重新测试</el-button>
      </template>
    </el-dialog>

    <!-- Sub2API Account Models Modal (One-Click Fetch + Checkbox Picker) -->
    <AccountModelsModal v-model="modelsDialog" :account="modelsAccount" @saved="onModelsSaved" />

    <!-- Sub2API Scheduled Tests Modal -->
    <AccountScheduledTestsModal v-model="scheduledTestsDialog" :account="scheduledTestsAccount" @changed="loadAccounts(true)" />

    <!-- Sub2API Usage Stats Chart Modal -->
    <AccountStatsModal v-model="statsDialog" :account="statsAccount" />

    <!-- Rotate 2FA Modal -->
    <el-dialog v-model="rotateDialog" title="换绑 GPT 2FA 并更新配置" width="min(600px, 94vw)" :close-on-click-modal="false" destroy-on-close @closed="closeRotate">
      <el-form v-if="!rotateJob" label-position="top" @submit.prevent="startRotate">
        <div class="form-grid">
          <el-form-item label="GPT 邮箱" required><el-input v-model="rotateForm.email" autocomplete="off" /></el-form-item>
          <el-form-item label="GPT 密码" required><el-input v-model="rotateForm.password" type="password" show-password autocomplete="new-password" /></el-form-item>
        </div>
        <el-form-item label="当前 2FA 密钥（未开启可留空）">
          <el-input v-model="rotateForm.totp_secret" autocomplete="off" />
        </el-form-item>
        <el-form-item label="出站代理（可选）"><el-input v-model="rotateForm.proxy" autocomplete="off" placeholder="http://127.0.0.1:7890" /></el-form-item>
        <el-checkbox v-model="rotateForm.show_browser">显示浏览器窗口</el-checkbox>
      </el-form>
      <div v-else>
        <el-alert v-if="rotateJob.prompt" type="warning" :title="rotateJob.prompt" :closable="false" style="margin-bottom: 10px" />
        <p><strong>状态：</strong>{{ rotateJob.status }} · {{ rotateJob.results[0]?.step || '' }} {{ rotateJob.results[0]?.message || '' }}</p>
        <div v-if="rotateJob.results[0]?.new_totp_secret" style="margin: 12px 0">
          <p><strong>新 2FA 密钥：</strong><code>{{ rotateJob.results[0].new_totp_secret }}</code>
            <el-button size="small" style="margin-left: 8px" @click="copyText(rotateJob.results[0].new_totp_secret || '', '新 2FA 密钥')">复制</el-button>
          </p>
          <p v-if="rotateJob.results[0].new_totp_code"><strong>当前验证码：</strong><code>{{ rotateJob.results[0].new_totp_code }}</code></p>
        </div>
      </div>
      <template #footer>
        <el-button @click="rotateDialog = false">关闭</el-button>
        <el-button v-if="!rotateJob" type="primary" :loading="rotateBusy" :disabled="!rotateForm.email.trim() || !rotateForm.password" @click="startRotate">开始换绑</el-button>
      </template>
    </el-dialog>
  </section>
</template>

<style scoped>
.sub2-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 20px; border-bottom: 1px solid var(--border-subtle); }
.sub2-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; flex: 1; min-width: 260px; }
.filter-search { width: 240px; }
.filter-select { width: 132px; }
.sub2-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sub2-bulk-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 20px; background: var(--accent-soft); border-bottom: 1px solid color-mix(in srgb, var(--accent) 20%, transparent); }
.bulk-left, .bulk-right { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sub2-table :deep(.el-table__header .cell) { white-space: nowrap; }
.cell-name { display: flex; flex-direction: column; line-height: 1.38; gap: 1px; }
.name-title { font-weight: 600; word-break: break-all; color: var(--text); }
.name-sub { font-size: 12px; color: var(--text-dim); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 220px; }
.mono { font-family: var(--mono); font-size: 12px; }
.platform-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.plat-pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
.plat-openai { background: rgba(16, 185, 129, 0.13); color: #059669; }
.plat-workbuddy { background: rgba(79, 70, 229, 0.12); color: #4f46e5; }
:global(html.dark) .plat-openai { background: rgba(16, 185, 129, 0.18); color: #34d399; }
:global(html.dark) .plat-workbuddy { background: rgba(99, 102, 241, 0.22); color: #a5b4fc; }
.type-pill { display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 500; background: var(--panel-2); border: 1px solid var(--border-subtle); color: var(--text-secondary); }
.plan-pill { display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600; background: rgba(139, 92, 246, 0.12); color: #7c3aed; }
:global(html.dark) .plan-pill { background: rgba(139, 92, 246, 0.2); color: #c4b5fd; }
.cap-badge { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 7px; font-size: 12px; font-variant-numeric: tabular-nums; font-weight: 600; }
.cap-idle { background: var(--panel-2); color: var(--text-dim); border: 1px solid var(--border-subtle); }
.cap-busy { background: rgba(245, 158, 11, 0.14); color: #b45309; }
.cap-full { background: rgba(239, 68, 68, 0.14); color: #dc2626; }
:global(html.dark) .cap-busy { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
:global(html.dark) .cap-full { background: rgba(239, 68, 68, 0.2); color: #f87171; }
.status-cell { display: flex; flex-direction: column; gap: 2px; }
.status-line { display: flex; align-items: center; gap: 5px; }
.status-sub { font-size: 11px; color: var(--text-dim); }
.err-dot { display: inline-flex; align-items: center; justify-content: center; width: 16px; height: 16px; border-radius: 50%; background: var(--err); color: #fff; font-size: 11px; font-weight: 700; cursor: help; }
.stats-mini { display: flex; flex-direction: column; font-size: 12px; line-height: 1.4; font-variant-numeric: tabular-nums; }
.group-pills { display: flex; flex-wrap: wrap; gap: 4px; }
.expiry-cell { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; }
.row-actions { display: flex; align-items: center; gap: 6px; white-space: nowrap; }
.table-pagination { padding: 14px 20px; justify-content: flex-end; }
.popover-menu { display: flex; flex-direction: column; gap: 4px; }
.popover-row { display: flex; align-items: center; justify-content: space-between; padding: 5px 8px; font-size: 13px; }
.popover-title { font-size: 11px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--text-muted); padding: 4px 8px 2px; }
.popover-divider { height: 1px; background: var(--border-subtle); margin: 4px 0; }
.popover-item { display: flex; align-items: center; justify-content: space-between; padding: 7px 9px; border-radius: 8px; font-size: 13px; cursor: pointer; transition: background-color 0.14s ease, color 0.14s ease; }
.popover-item:hover, .popover-item.active { background: var(--accent-soft); color: var(--accent); font-weight: 500; }
.popover-btn { display: flex; align-items: center; gap: 8px; width: 100%; border: 0; background: transparent; color: var(--text-secondary); padding: 7px 9px; border-radius: 8px; font-size: 13px; text-align: left; cursor: pointer; transition: background-color 0.14s ease, color 0.14s ease; }
.popover-btn:hover { background: var(--accent-soft); color: var(--accent); }
.col-toggle-list { display: grid; grid-template-columns: 1fr 1fr; gap: 2px 8px; padding: 2px 6px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0 14px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0 12px; }
.oauth-box { display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; }
.oauth-step { padding: 14px 16px; border-radius: 12px; border: 1px solid color-mix(in srgb, var(--accent) 24%, var(--border)); background: color-mix(in srgb, var(--accent) 4.5%, var(--panel)); box-shadow: var(--shadow-xs); }
.oauth-step-head { display: flex; align-items: center; gap: 9px; margin-bottom: 10px; font-size: 13.5px; color: var(--text); }
.step-num { display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px; border-radius: 50%; background: linear-gradient(135deg, #4f46e5, #7c3aed); color: #fff; font-size: 12px; font-weight: 700; box-shadow: 0 2px 6px rgba(79, 70, 229, 0.28); }
.bulk-field { margin-bottom: 12px; }
.bulk-sub { margin-top: 6px; }
.stats-summary { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 16px; }
.stat-box { padding: 14px 16px; border-radius: 12px; background: var(--panel-2); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: 4px; }
.stat-box small { color: var(--text-dim); font-size: 12px; }
.stat-box strong { font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; color: var(--text); }
.test-account-header { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 14px; border-radius: 10px; background: var(--panel-2); border: 1px solid var(--border); margin-bottom: 14px; }
.test-terminal { min-height: 112px; max-height: 220px; overflow-y: auto; padding: 14px 16px; border-radius: 12px; background: #0f172a; color: #e2e8f0; font-family: var(--mono); font-size: 12.5px; line-height: 1.65; border: 1px solid rgba(148, 163, 184, 0.16); }
.term-ok { color: #34d399; font-weight: 700; margin-bottom: 6px; }
.term-err { color: #f87171; font-weight: 700; margin-bottom: 6px; }
.term-warn { color: #fbbf24; }
.term-dim { color: #94a3b8; }
.term-body { white-space: pre-wrap; word-break: break-word; color: #cbd5e1; }
.acct-models-cell { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; cursor: pointer; }
.models-unset-chip { display: inline-flex; align-items: center; gap: 4px; font-size: 11.5px; color: var(--accent); background: var(--accent-soft); padding: 2px 8px; border-radius: 6px; border: 1px dashed color-mix(in srgb, var(--accent) 40%, transparent); }
.models-unset-chip:hover { filter: brightness(0.96); }
.usage-win-cell { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.usage-bars { display: flex; flex-direction: column; gap: 5px; flex: 1; min-width: 165px; }
.uw-block { display: flex; flex-direction: column; gap: 2px; }
.uw-stats-row { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; }
.uw-pill { display: inline-block; padding: 0 5px; border-radius: 4px; background: var(--panel-2); color: var(--text-dim); font-size: 9.5px; line-height: 16px; font-variant-numeric: tabular-nums; }
.uw-pill-cost { color: #059669; font-weight: 600; }
.uw-pill-est { color: #4f46e5; }
.uw-row { display: flex; align-items: center; gap: 5px; }
.uw-badge { width: 26px; flex-shrink: 0; text-align: center; border-radius: 4px; font-size: 10px; font-weight: 700; line-height: 16px; }
.uw-badge-5h { background: rgba(99, 102, 241, 0.14); color: #4f46e5; }
.uw-badge-7d { background: rgba(16, 185, 129, 0.14); color: #059669; }
.uw-track { flex: 1; min-width: 44px; height: 6px; border-radius: 999px; background: var(--panel-2); overflow: hidden; }
.uw-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease, background-color 0.25s ease; }
.uw-pct { font-size: 10.5px; font-weight: 600; width: 34px; text-align: right; flex-shrink: 0; }
.uw-pct-ok { color: #16a34a; }
.uw-pct-warn { color: #d97706; }
.uw-pct-danger { color: #dc2626; }
.uw-reset-inline { font-size: 10px; color: var(--text-dim); flex-shrink: 0; min-width: 36px; text-align: right; font-variant-numeric: tabular-nums; }
.uw-sub-exp { font-size: 10.5px; color: var(--text-dim); line-height: 1.3; }
.uw-sub-exp.warn { color: #d97706; font-weight: 600; }
.uw-sub-exp.danger { color: #dc2626; font-weight: 600; }
.edit-models-box { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--panel-2); flex-wrap: wrap; }
.edit-models-tags { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; flex: 1; }
</style>

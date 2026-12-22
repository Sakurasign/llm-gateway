<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Check,
  Connection,
  CopyDocument,
  Delete,
  Download,
  Edit,
  FolderOpened,
  Link,
  Monitor,
  Plus,
  Refresh,
  Search,
  Upload
} from '@element-plus/icons-vue'
import {
  api,
  type ParsedProxyPreviewNode,
  type ProxyCoreStatus,
  type ProxyParsePreviewResult,
  type ProxySubscriptionItem,
  type Sub2ProxyAccountSummary,
  type Sub2ProxyItem,
  type Sub2ProxyQualityResult
} from '../api/client'
import { usePersistedRef } from '../utils/prefs'

const ALL_PROTOCOLS = [
  { label: 'HTTP', value: 'http' },
  { label: 'HTTPS', value: 'https' },
  { label: 'SOCKS5', value: 'socks5' },
  { label: 'SOCKS5H', value: 'socks5h' },
  { label: 'VLESS', value: 'vless' },
  { label: 'VMESS', value: 'vmess' },
  { label: 'TROJAN', value: 'trojan' },
  { label: 'SS (Shadowsocks)', value: 'ss' },
  { label: 'SSR', value: 'ssr' },
  { label: 'Hysteria2', value: 'hysteria2' },
  { label: 'Hysteria', value: 'hysteria' },
  { label: 'TUIC', value: 'tuic' },
  { label: 'AnyTLS', value: 'anytls' },
  { label: 'WireGuard', value: 'wireguard' }
]

const CORE_PROTOCOLS = new Set(['vless', 'vmess', 'trojan', 'ss', 'ssr', 'hysteria2', 'hysteria', 'tuic', 'anytls', 'wireguard', 'snell', 'ssh'])

const loading = ref(false)
const saving = ref(false)
const error = ref('')
const proxies = ref<Sub2ProxyItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = usePersistedRef<number>('sub2.proxies.page_size', 20, (v): v is number => typeof v === 'number' && v > 0)
const selectedRows = ref<Sub2ProxyItem[]>([])
const selectedIds = computed(() => selectedRows.value.map(r => r.id))

const coreStatus = ref<ProxyCoreStatus | null>(null)
const subscriptions = ref<ProxySubscriptionItem[]>([])

const filters = reactive({
  search: '',
  protocol: '',
  status: '',
  subscription_id: undefined as number | undefined
})
const sortState = reactive<{ sort_by: string; sort_order: 'asc' | 'desc' }>({
  sort_by: 'id',
  sort_order: 'desc'
})

// Testing, Quality & Entry IP resolution state
const testingIds = ref<Set<number>>(new Set())
const qualityIds = ref<Set<number>>(new Set())
const resolvingIds = ref<Set<number>>(new Set())
const batchTesting = ref(false)
const batchQualityChecking = ref(false)
const directChecking = ref(false)

// Quality report modal
const qualityDialog = ref(false)
const qualityReportTitle = ref('')
const qualityReport = ref<Sub2ProxyQualityResult | null>(null)

// Bound accounts modal
const accountsDialog = ref(false)
const accountsLoading = ref(false)
const accountsProxy = ref<Sub2ProxyItem | null>(null)
const proxyAccounts = ref<Sub2ProxyAccountSummary[]>([])

// Single Create / Edit modal
const formDialog = ref(false)
const editingProxy = ref<Sub2ProxyItem | null>(null)
const quickPasteLine = ref('')
const form = reactive({
  name: '',
  protocol: 'http',
  host: '',
  port: 8080,
  username: '',
  password: '',
  status: 'active' as 'active' | 'inactive',
  expires_date: '',
  fallback_mode: 'none' as 'none' | 'proxy' | 'direct',
  backup_proxy_id: undefined as number | undefined,
  expiry_warn_days: 7,
  entry_ip: '',
  entry_dns: '',
  raw_line: ''
})
const isEditingCoreNode = computed(() => CORE_PROTOCOLS.has((form.protocol || '').toLowerCase()))

// Unified Universal Import / Subscription Unpack modal
const importDialog = ref(false)
const importRaw = ref('')
const importDefaultProto = ref<'http' | 'socks5' | 'socks5h' | 'https'>('http')
const importCustomDNS = ref('')
const importSkipDuplicates = ref(true)
const importSaveSub = ref(false)
const importSubName = ref('')
const importFileRef = ref<HTMLInputElement | null>(null)
const parsingPreview = ref(false)
const previewResult = ref<ProxyParsePreviewResult | null>(null)
const previewSearch = ref('')
const previewSelectedKeys = ref<Set<number>>(new Set())

const looksLikeSubURLInput = computed(() => {
  const lines = importRaw.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  return lines.some(l => /^https?:\/\/[^/\s]+(\/|\?)/i.test(l))
})

const filteredPreviewNodes = computed(() => {
  const nodes = previewResult.value?.nodes || []
  const kw = previewSearch.value.trim().toLowerCase()
  return nodes
    .map((node, index) => ({ node, index }))
    .filter(({ node }) => {
      if (!kw) return true
      return (
        node.name.toLowerCase().includes(kw) ||
        node.protocol.toLowerCase().includes(kw) ||
        node.host.toLowerCase().includes(kw) ||
        (node.entry_ip || '').toLowerCase().includes(kw) ||
        (node.summary || '').toLowerCase().includes(kw)
      )
    })
})

const selectedPreviewCount = computed(() => previewSelectedKeys.value.size)

// Saved Subscriptions Manager modal
const subsDialog = ref(false)
const subsLoading = ref(false)
const syncingSubIds = ref<Set<number>>(new Set())
const newSubForm = reactive({
  name: '',
  url: '',
  default_protocol: 'http',
  custom_dns: ''
})
const addingSub = ref(false)

// Export modal
const exportDialog = ref(false)
const exportJson = ref('')

let searchTimer: ReturnType<typeof setTimeout> | null = null
function debouncedLoad() {
  if (searchTimer) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    page.value = 1
    void loadProxies()
  }, 250)
}

async function loadCoreStatus() {
  try {
    coreStatus.value = await api.getProxyCoreStatus()
  } catch {
    // Non-fatal
  }
}

async function loadSubscriptions() {
  subsLoading.value = true
  try {
    const res = await api.listProxySubscriptions()
    subscriptions.value = res.data || []
  } catch {
    // Ignore silently on initial load
  } finally {
    subsLoading.value = false
  }
}

async function loadProxies() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.listSub2Proxies({
      page: page.value,
      page_size: pageSize.value,
      search: filters.search.trim() || undefined,
      protocol: filters.protocol || undefined,
      status: filters.status || undefined,
      subscription_id: filters.subscription_id || undefined,
      sort_by: sortState.sort_by,
      sort_order: sortState.sort_order
    })
    proxies.value = res.items || res.data || []
    total.value = res.total ?? proxies.value.length
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

function handleFilterChange() {
  page.value = 1
  void loadProxies()
}

function handleSortChange({ prop, order }: { prop: string | null; order: string | null }) {
  if (!prop || !order) {
    sortState.sort_by = 'id'
    sortState.sort_order = 'desc'
  } else {
    sortState.sort_by = prop
    sortState.sort_order = order === 'descending' ? 'desc' : 'asc'
  }
  page.value = 1
  void loadProxies()
}

function openCreateModal() {
  editingProxy.value = null
  quickPasteLine.value = ''
  form.name = ''
  form.protocol = 'http'
  form.host = ''
  form.port = 8080
  form.username = ''
  form.password = ''
  form.status = 'active'
  form.expires_date = ''
  form.fallback_mode = 'none'
  form.backup_proxy_id = undefined
  form.expiry_warn_days = 7
  form.entry_ip = ''
  form.entry_dns = ''
  form.raw_line = ''
  formDialog.value = true
}

function openEditModal(row: Sub2ProxyItem) {
  editingProxy.value = row
  quickPasteLine.value = ''
  form.name = row.name
  form.protocol = row.protocol || 'http'
  form.host = row.host
  form.port = row.port
  form.username = row.username || ''
  form.password = ''
  form.status = row.status === 'inactive' ? 'inactive' : 'active'
  form.expires_date = row.expires_at ? row.expires_at.slice(0, 10) : ''
  form.fallback_mode = (['none', 'proxy', 'direct'].includes(row.fallback_mode) ? row.fallback_mode : 'none') as typeof form.fallback_mode
  form.backup_proxy_id = row.backup_proxy_id ?? undefined
  form.expiry_warn_days = row.expiry_warn_days ?? 7
  form.entry_ip = row.entry_ip || ''
  form.entry_dns = row.entry_dns || ''
  form.raw_line = ''
  formDialog.value = true
}

async function applyQuickPasteSingle() {
  const line = quickPasteLine.value.trim()
  if (!line) return
  try {
    const res = await api.parseProxyPreview({ text: line, default_protocol: form.protocol || 'http', custom_dns: form.entry_dns.trim() || undefined })
    if (!res.nodes.length) {
      ElMessage.warning('未能从该内容识别到代理节点')
      return
    }
    const n = res.nodes[0]
    form.name = form.name.trim() || n.name
    form.protocol = n.protocol
    form.host = n.host
    form.port = n.port
    form.username = n.username || ''
    form.password = n.password || ''
    if (n.entry_ip) form.entry_ip = n.entry_ip
    if (n.entry_dns) form.entry_dns = n.entry_dns
    if (n.needs_core) {
      form.raw_line = line
    }
    ElMessage.success(`已自动识别 ${n.protocol.toUpperCase()} 节点：${n.host}:${n.port}`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function applyExpiryDays(days: number) {
  const d = new Date()
  d.setDate(d.getDate() + days)
  form.expires_date = d.toISOString().slice(0, 10)
}

async function submitForm() {
  if (saving.value) return
  if (!form.name.trim() || (!form.raw_line.trim() && (!form.host.trim() || !form.port))) {
    ElMessage.warning('请填写代理名称、主机和端口（或粘贴节点链接自动识别）')
    return
  }
  saving.value = true
  try {
    let expiresAt: number | null = null
    if (form.expires_date) {
      const ts = Math.floor(new Date(form.expires_date + 'T23:59:59Z').getTime() / 1000)
      if (Number.isFinite(ts) && ts > 0) expiresAt = ts
    }
    await api.saveProxy({
      name: form.name.trim(),
      protocol: form.protocol,
      host: form.host.trim(),
      port: form.port,
      username: form.username.trim() || null,
      password: form.password || undefined,
      status: form.status,
      expires_at: expiresAt,
      fallback_mode: form.fallback_mode,
      backup_proxy_id: form.fallback_mode === 'proxy' ? (form.backup_proxy_id ?? null) : null,
      expiry_warn_days: form.expiry_warn_days,
      entry_ip: form.entry_ip.trim() || undefined,
      entry_dns: form.entry_dns.trim() || undefined,
      raw_line: form.raw_line.trim() || undefined
    }, editingProxy.value?.id)
    formDialog.value = false
    ElMessage.success(editingProxy.value ? '代理已更新' : '代理已创建')
    await loadProxies()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// =========================================================================
// Universal Import / Subscription Unpack Workflow
// =========================================================================

function openImportDialog() {
  importRaw.value = ''
  importCustomDNS.value = ''
  importSkipDuplicates.value = true
  importSaveSub.value = false
  importSubName.value = ''
  previewResult.value = null
  previewSearch.value = ''
  previewSelectedKeys.value = new Set()
  importDialog.value = true
}

function triggerFileImport() {
  importFileRef.value?.click()
}

async function handleImportFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  try {
    const text = await file.text()
    importRaw.value = text
    if (!importSubName.value) {
      importSubName.value = file.name.replace(/\.(yaml|yml|txt|json|conf)$/i, '')
    }
    previewResult.value = null
    ElMessage.success(`已载入文件 ${file.name}（${text.length} 字符），点击「解析并拆分预览」查看节点`)
  } catch {
    ElMessage.error('读取文件失败')
  } finally {
    input.value = ''
  }
}

async function runParsePreview() {
  if (!importRaw.value.trim() || parsingPreview.value) return
  parsingPreview.value = true
  try {
    const res = await api.parseProxyPreview({
      text: importRaw.value,
      default_protocol: importDefaultProto.value,
      custom_dns: importCustomDNS.value.trim() || undefined
    })
    previewResult.value = res
    if (res.core_status) coreStatus.value = res.core_status
    if (!importSubName.value && res.suggested_name) {
      importSubName.value = res.suggested_name
    }
    // Auto-select all non-duplicate nodes (or all nodes if skipDuplicates is false)
    const nextSel = new Set<number>()
    res.nodes.forEach((n, idx) => {
      if (!importSkipDuplicates.value || !n.duplicate) {
        nextSel.add(idx)
      }
    })
    previewSelectedKeys.value = nextSel
    const pinMsg = res.pinned_entry_count ? `，已通过专用 DNS 固定 ${res.pinned_entry_count} 个节点入口 IP` : ''
    ElMessage.success(`解析成功：共拆出 ${res.total} 个节点${pinMsg}`)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    parsingPreview.value = false
  }
}

function togglePreviewNode(idx: number) {
  const next = new Set(previewSelectedKeys.value)
  if (next.has(idx)) next.delete(idx)
  else next.add(idx)
  previewSelectedKeys.value = next
}

function selectPreviewBatch(mode: 'non_dup' | 'filtered' | 'none') {
  const next = new Set<number>()
  if (mode === 'non_dup') {
    (previewResult.value?.nodes || []).forEach((n, idx) => {
      if (!n.duplicate) next.add(idx)
    })
  } else if (mode === 'filtered') {
    filteredPreviewNodes.value.forEach(({ index }) => next.add(index))
  }
  previewSelectedKeys.value = next
}

async function confirmUniversalImport() {
  if (saving.value) return
  if (!importRaw.value.trim() && !previewResult.value) return

  saving.value = true
  try {
    let created = 0
    let skipped = 0
    let pinned = 0

    if (previewResult.value && previewResult.value.nodes.length > 0) {
      const chosen = previewResult.value.nodes.filter((_, idx) => previewSelectedKeys.value.has(idx))
      if (!chosen.length) {
        ElMessage.warning('请至少勾选一个要导入的节点')
        return
      }
      // If user also wants to save the subscription URL as a reusable source:
      let subId: number | undefined
      if (importSaveSub.value && previewResult.value.source_urls?.length) {
        try {
          const subRes = await api.createProxySubscription({
            name: importSubName.value.trim() || previewResult.value.suggested_name || undefined,
            url: previewResult.value.source_urls[0],
            default_protocol: importDefaultProto.value,
            custom_dns: importCustomDNS.value.trim() || undefined,
            auto_sync: false
          })
          subId = subRes.id
        } catch {
          // Non-fatal if subscription name already exists
        }
      }
      const items = chosen.map((n: ParsedProxyPreviewNode) => ({
        name: n.name,
        protocol: n.protocol,
        host: n.host,
        port: n.port,
        username: n.username || null,
        password: n.password || undefined,
        node_config: n.node_config,
        raw_uri: n.raw_uri,
        entry_ip: n.entry_ip,
        entry_dns: n.entry_dns,
        source_tag: importSubName.value.trim() || previewResult.value?.suggested_name || n.source_format || '',
        subscription_id: subId ?? null
      }))
      const res = await api.batchCreateProxies({
        items,
        skip_duplicates: importSkipDuplicates.value,
        source_tag: importSubName.value.trim() || previewResult.value?.suggested_name || ''
      })
      created = res.created
      skipped = res.skipped
      pinned = chosen.filter(x => Boolean(x.entry_ip)).length
    } else {
      const res = await api.batchCreateProxies({
        text: importRaw.value,
        default_protocol: importDefaultProto.value,
        custom_dns: importCustomDNS.value.trim() || undefined,
        skip_duplicates: importSkipDuplicates.value,
        save_subscription: importSaveSub.value && looksLikeSubURLInput.value,
        subscription_name: importSubName.value.trim() || undefined
      })
      created = res.created
      skipped = res.skipped
      pinned = res.pinned_entry_count || 0
    }

    importDialog.value = false
    const extra = [
      skipped > 0 ? `跳过 ${skipped} 条` : '',
      pinned > 0 ? `入口 IP 固定 ${pinned} 条` : ''
    ].filter(Boolean).join('，')
    ElMessage.success(`节点拆分导入完成：新增 ${created} 个${extra ? `（${extra}）` : ''}`)
    await Promise.all([loadProxies(), loadSubscriptions(), loadCoreStatus()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// =========================================================================
// Subscription Sources Management
// =========================================================================

function openSubsDialog() {
  subsDialog.value = true
  void loadSubscriptions()
}

async function handleAddSubscription() {
  if (!newSubForm.url.trim() || addingSub.value) return
  addingSub.value = true
  try {
    const res = await api.createProxySubscription({
      name: newSubForm.name.trim() || undefined,
      url: newSubForm.url.trim(),
      default_protocol: newSubForm.default_protocol,
      custom_dns: newSubForm.custom_dns.trim() || undefined,
      auto_sync: true
    })
    newSubForm.name = ''
    newSubForm.url = ''
    newSubForm.custom_dns = ''
    if (res.sync_error) {
      ElMessage.warning(`订阅已保存，但首次拉取失败：${res.sync_error}`)
    } else {
      const pinMsg = res.pinned_entry_count ? `，固定入口 IP ${res.pinned_entry_count} 个` : ''
      ElMessage.success(`订阅已添加并拆分入库：新增 ${res.created} 个，更新 ${res.updated} 个${pinMsg}`)
    }
    await Promise.all([loadSubscriptions(), loadProxies()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    addingSub.value = false
  }
}

async function handleSyncSubscription(sub: ProxySubscriptionItem, pruneMissing = false) {
  syncingSubIds.value = new Set(syncingSubIds.value).add(sub.id)
  try {
    const res = await api.syncProxySubscription(sub.id, pruneMissing)
    const parts = [`新增 ${res.created}`, `更新 ${res.updated}`]
    if (res.pruned > 0) parts.push(`清理失效 ${res.pruned}`)
    if (res.pinned_entry_count) parts.push(`固定入口 IP ${res.pinned_entry_count}`)
    ElMessage.success(`「${sub.name}」同步完成：${parts.join('，')}`)
    await Promise.all([loadSubscriptions(), loadProxies()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    const next = new Set(syncingSubIds.value)
    next.delete(sub.id)
    syncingSubIds.value = next
  }
}

async function handleDeleteSubscription(sub: ProxySubscriptionItem) {
  let deleteNodes = false
  try {
    await ElMessageBox.confirm(
      `确定删除订阅源「${sub.name}」？点击「确定」仅删除订阅记录（保留已拆分节点），若需同时清理该订阅下未绑定账号的节点请在下方选择。`,
      '删除订阅源',
      {
        type: 'warning',
        distinguishCancelAndClose: true,
        confirmButtonText: '仅删订阅保留节点',
        cancelButtonText: '连同未用节点一起删'
      }
    )
    deleteNodes = false
  } catch (action) {
    if (action === 'cancel') {
      deleteNodes = true
    } else {
      return
    }
  }
  try {
    const res = await api.deleteProxySubscription(sub.id, deleteNodes)
    ElMessage.success(`订阅源已删除${res.deleted_nodes ? `，并清理了 ${res.deleted_nodes} 个未绑定节点` : ''}`)
    if (filters.subscription_id === sub.id) {
      filters.subscription_id = undefined
    }
    await Promise.all([loadSubscriptions(), loadProxies()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function filterBySubscription(subId: number) {
  filters.subscription_id = subId
  subsDialog.value = false
  page.value = 1
  void loadProxies()
}

// =========================================================================
// Testing, Quality Check & Entry IP Pinning
// =========================================================================

async function handleResolveEntryIP(row: Sub2ProxyItem) {
  let customDNS = row.entry_dns || ''
  if (!customDNS || customDNS === 'hosts') {
    try {
      const promptRes = await ElMessageBox.prompt(
        '输入机场专用 DNS 服务器地址（支持 tcp://x.x.x.x:8080、udp://x.x.x.x:53 或 https://.../dns-query），系统将解析并固定该节点的入口 IPv4：',
        `专用 DNS 固定入口 IP · ${row.name}`,
        {
          inputValue: customDNS === 'hosts' ? '' : customDNS,
          inputPlaceholder: '例如：tcp://1.2.3.4:8080',
          confirmButtonText: '解析并固定',
          cancelButtonText: '取消'
        }
      )
      customDNS = (promptRes.value || '').trim()
    } catch {
      return
    }
  }
  resolvingIds.value = new Set(resolvingIds.value).add(row.id)
  try {
    const res = await api.resolveProxyEntryIP(row.id, customDNS)
    ElMessage.success(res.message || `入口 IP 已固定为 ${res.entry_ip}`)
    await loadProxies()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    const next = new Set(resolvingIds.value)
    next.delete(row.id)
    resolvingIds.value = next
  }
}

async function handleTestOne(row: Sub2ProxyItem, silent = false) {
  testingIds.value = new Set(testingIds.value).add(row.id)
  try {
    const res = await api.testProxy(row.id)
    if (!silent) {
      if (res.success) {
        ElMessage.success(`${row.name} 连通正常 · ${res.latency_ms ?? 0}ms${res.ip_address ? ` · ${res.ip_address}` : ''}`)
      } else {
        ElMessage.warning(`${row.name} 连接失败：${res.message}`)
      }
    }
    await Promise.all([loadProxies(), loadCoreStatus()])
  } catch (e) {
    if (!silent) ElMessage.error((e as Error).message)
  } finally {
    const next = new Set(testingIds.value)
    next.delete(row.id)
    testingIds.value = next
  }
}

async function handleQualityOne(row: Sub2ProxyItem, openDialog = true) {
  qualityIds.value = new Set(qualityIds.value).add(row.id)
  try {
    const res = await api.checkProxyQuality(row.id)
    await Promise.all([loadProxies(), loadCoreStatus()])
    if (openDialog) {
      qualityReportTitle.value = `质量检测报告 · ${row.name}`
      qualityReport.value = res
      qualityDialog.value = true
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    const next = new Set(qualityIds.value)
    next.delete(row.id)
    qualityIds.value = next
  }
}

function openCachedQualityReport(row: Sub2ProxyItem) {
  if (!row.quality_checked) {
    void handleQualityOne(row, true)
    return
  }
  const items = row.quality_items || []
  qualityReportTitle.value = `质量检测报告 · ${row.name}`
  qualityReport.value = {
    proxy_id: row.id,
    score: row.quality_score ?? 0,
    grade: row.quality_grade || '-',
    summary: row.quality_summary || '',
    status: row.quality_status || '',
    exit_ip: row.ip_address,
    country: row.country,
    country_code: row.country_code,
    region: row.region,
    city: row.city,
    base_latency_ms: row.latency_ms ?? undefined,
    passed_count: items.filter(i => i.status === 'pass').length,
    warn_count: items.filter(i => i.status === 'warn').length,
    failed_count: items.filter(i => i.status === 'fail').length,
    challenge_count: items.filter(i => i.status === 'challenge').length,
    checked_at: row.quality_checked,
    items
  }
  qualityDialog.value = true
}

async function handleDirectCheck() {
  if (directChecking.value) return
  directChecking.value = true
  try {
    const res = await api.checkDirectIPQuality()
    qualityReportTitle.value = '服务器直连 IP 质量检测报告（无代理）'
    qualityReport.value = res
    qualityDialog.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    directChecking.value = false
  }
}

async function handleBatchTest() {
  const targets = selectedRows.value.length > 0 ? selectedRows.value : proxies.value
  if (!targets.length || batchTesting.value) return
  batchTesting.value = true
  try {
    for (const row of targets) {
      await handleTestOne(row, true)
    }
    ElMessage.success(`已完成 ${targets.length} 个节点的连通性测试`)
  } finally {
    batchTesting.value = false
  }
}

async function handleBatchQualityCheck() {
  const targets = selectedRows.value.length > 0 ? selectedRows.value : proxies.value
  if (!targets.length || batchQualityChecking.value) return
  batchQualityChecking.value = true
  try {
    for (const row of targets) {
      await handleQualityOne(row, false)
    }
    ElMessage.success(`已完成 ${targets.length} 个节点的 AI 目标质量检测`)
  } finally {
    batchQualityChecking.value = false
  }
}

async function handleDeleteOne(row: Sub2ProxyItem) {
  try {
    await ElMessageBox.confirm(`确定删除代理节点「${row.name}」？`, '删除代理', { type: 'warning' })
  } catch {
    return
  }
  try {
    await api.deleteProxy(row.id)
    ElMessage.success('代理已删除')
    await loadProxies()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function handleBatchDelete() {
  if (!selectedIds.value.length) return
  try {
    await ElMessageBox.confirm(`确定删除选中的 ${selectedIds.value.length} 个代理？（关联了账号的代理会自动跳过）`, '批量删除代理', { type: 'warning' })
  } catch {
    return
  }
  try {
    const res = await api.batchDeleteProxies(selectedIds.value)
    ElMessage.success(`已删除 ${res.deleted_ids.length} 个${res.skipped.length ? `，跳过 ${res.skipped.length} 个使用中代理` : ''}`)
    await loadProxies()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openAccountsModal(row: Sub2ProxyItem) {
  accountsProxy.value = row
  accountsDialog.value = true
  accountsLoading.value = true
  proxyAccounts.value = []
  try {
    proxyAccounts.value = (await api.getProxyAccounts(row.id)).data || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    accountsLoading.value = false
  }
}

async function openExportModal() {
  try {
    const res = await api.exportProxiesData(selectedIds.value)
    exportJson.value = res.json
    exportDialog.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(`${label}已复制`)
  } catch {
    ElMessage.warning('无法访问剪贴板，请手动复制')
  }
}

function copyProxyUrl(row: Sub2ProxyItem) {
  const host = row.host.includes(':') ? `[${row.host}]` : row.host
  const auth = row.username ? `${row.username}@` : ''
  void copyText(`${row.protocol}://${auth}${host}:${row.port}`, '代理地址')
}

function formatLocation(row: Sub2ProxyItem): string {
  const parts = [row.country, row.region, row.city].filter(Boolean)
  const uniq = Array.from(new Set(parts))
  if (uniq.length > 0) return uniq.join(' · ')
  return row.country_code || ''
}

function protocolTagType(proto: string): 'primary' | 'success' | 'warning' | 'danger' | 'info' {
  const p = (proto || '').toLowerCase()
  if (p === 'vless' || p === 'trojan' || p === 'anytls') return 'success'
  if (p === 'hysteria2' || p === 'hysteria' || p === 'tuic') return 'warning'
  if (p === 'vmess' || p === 'ss' || p === 'ssr' || p === 'wireguard') return 'primary'
  if (p.startsWith('socks5')) return 'primary'
  return 'info'
}

function formatDetectedLabel(fmt: string): string {
  const map: Record<string, string> = {
    subscription_url: '在线订阅链接',
    clash_yaml: 'Clash / Mihomo YAML',
    base64_subscription: 'Base64 节点订阅',
    share_links: '节点分享链接',
    singbox_json: 'sing-box JSON',
    sub2api_json: 'Sub2API JSON',
    json: '通用 JSON',
    text_lines: '住宅 / 静态 IP 文本',
    mixed: '混合格式'
  }
  return map[fmt] || fmt
}

function targetLabel(target: string): string {
  const map: Record<string, string> = {
    base_connectivity: '基础出口连通性',
    openai: 'OpenAI API',
    chatgpt: 'ChatGPT 直连',
    anthropic: 'Anthropic (Claude)',
    gemini: 'Google Gemini',
    grok: 'xAI Grok'
  }
  return map[target] || target
}

function qualityItemTagType(st: string): 'success' | 'warning' | 'danger' | 'info' {
  if (st === 'pass' || st === 'healthy') return 'success'
  if (st === 'warn') return 'warning'
  if (st === 'challenge' || st === 'fail' || st === 'failed') return 'danger'
  return 'info'
}

function qualityStatusLabel(st: string): string {
  const map: Record<string, string> = {
    pass: '通过',
    healthy: '健康',
    warn: '告警',
    challenge: 'CF 挑战',
    fail: '失败',
    failed: '失败'
  }
  return map[st] || st || '-'
}

function fallbackLabel(mode: string): string {
  if (mode === 'proxy') return '切备用代理'
  if (mode === 'direct') return '降级直连'
  return '不回退'
}

function downloadExport() {
  const blob = new Blob([exportJson.value], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'sakura-proxies.json'
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

onMounted(() => {
  void loadProxies()
  void loadCoreStatus()
  void loadSubscriptions()
})
</script>

<template>
  <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />

  <!-- Built-in Mihomo Core Status Strip -->
  <div v-if="coreStatus" class="core-status-bar" :class="coreStatus.available ? 'core-ready' : 'core-missing'">
    <div class="core-status-left">
      <span class="core-dot" :class="coreStatus.available ? 'dot-ok' : 'dot-warn'" />
      <template v-if="coreStatus.available">
        <strong>内置 Mihomo 代理内核就绪</strong>
        <span class="dim">· 支持 VLESS / VMess / Trojan / SS / Hy2 / TUIC / AnyTLS / WireGuard + SOCKS5H 远端解析 + 专用 TCP DNS 入口 IP 固定</span>
        <el-tag v-if="coreStatus.active_listeners > 0" size="small" type="success" effect="light">
          活跃隧道 {{ coreStatus.active_listeners }}
        </el-tag>
      </template>
      <template v-else>
        <strong>未检测到 Mihomo 内核</strong>
        <span class="dim">· HTTP/HTTPS/SOCKS5 可正常直用；{{ coreStatus.install_hint }}</span>
      </template>
    </div>
    <el-button link size="small" :icon="Refresh" @click="loadCoreStatus">刷新内核状态</el-button>
  </div>

  <div class="panel">
    <!-- Toolbar -->
    <div class="sub2-toolbar">
      <div class="sub2-filters">
        <el-input
          v-model="filters.search"
          placeholder="搜索节点名、主机、入口/出口 IP、地区或来源"
          :prefix-icon="Search"
          clearable
          class="filter-search"
          @input="debouncedLoad"
        />
        <el-select v-model="filters.protocol" placeholder="全部协议" clearable class="filter-select" @change="handleFilterChange">
          <el-option v-for="p in ALL_PROTOCOLS" :key="p.value" :label="p.label" :value="p.value" />
        </el-select>
        <el-select
          v-if="subscriptions.length > 0"
          v-model="filters.subscription_id"
          placeholder="全部订阅源"
          clearable
          class="filter-select-wide"
          @change="handleFilterChange"
        >
          <el-option v-for="sub in subscriptions" :key="sub.id" :label="`${sub.name} (${sub.node_count})`" :value="sub.id" />
        </el-select>
        <el-select v-model="filters.status" placeholder="全部状态" clearable class="filter-select-sm" @change="handleFilterChange">
          <el-option label="正常" value="active" />
          <el-option label="已停用" value="inactive" />
        </el-select>
      </div>

      <div class="sub2-actions">
        <el-button :icon="Refresh" :loading="loading" title="刷新" @click="loadProxies" />
        <el-button :icon="Monitor" :loading="directChecking" @click="handleDirectCheck">直连 IP 检测</el-button>
        <el-button :icon="Connection" :loading="batchTesting" :disabled="!proxies.length" @click="handleBatchTest">
          {{ selectedIds.length ? `测试选中 (${selectedIds.length})` : '批量测速' }}
        </el-button>
        <el-button :icon="Check" :loading="batchQualityChecking" :disabled="!proxies.length" @click="handleBatchQualityCheck">
          {{ selectedIds.length ? `质检选中 (${selectedIds.length})` : '批量质检' }}
        </el-button>
        <el-button v-if="selectedIds.length > 0" type="danger" plain :icon="Delete" @click="handleBatchDelete">
          批量删除 ({{ selectedIds.length }})
        </el-button>
        <el-button :icon="Download" @click="openExportModal">{{ selectedIds.length ? `导出选中 (${selectedIds.length})` : '导出' }}</el-button>
        <el-button :icon="Link" @click="openSubsDialog">
          订阅源{{ subscriptions.length ? ` (${subscriptions.length})` : '' }}
        </el-button>
        <el-button type="primary" :icon="Upload" @click="openImportDialog">导入 / 拆分订阅</el-button>
        <el-button :icon="Plus" @click="openCreateModal">单个添加</el-button>
      </div>
    </div>

    <!-- Proxies Table -->
    <el-table
      v-loading="loading"
      :data="proxies"
      row-key="id"
      class="sub2-table"
      empty-text="暂无出站节点，点击右上角「导入 / 拆分订阅」粘贴任意订阅链接、Clash YAML、分享链接或 ip:port:user:pass"
      @sort-change="handleSortChange"
      @selection-change="selectedRows = $event"
    >
      <el-table-column type="selection" width="44" />

      <el-table-column label="节点名称" prop="name" sortable="custom" min-width="175">
        <template #default="{ row }">
          <div class="name-cell">
            <strong class="name-title">{{ row.name }}</strong>
            <span v-if="row.source_tag" class="source-badge">{{ row.source_tag }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="协议" prop="protocol" sortable="custom" width="110">
        <template #default="{ row }">
          <el-tag size="small" :type="protocolTagType(row.protocol)" effect="light">
            {{ (row.protocol || 'http').toUpperCase() }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column label="节点地址 / 入口固定" min-width="225">
        <template #default="{ row }">
          <div class="addr-col">
            <div class="addr-cell">
              <code class="mono">{{ row.host }}:{{ row.port }}</code>
              <el-button link :icon="CopyDocument" size="small" title="复制节点地址" @click="copyProxyUrl(row)" />
            </div>
            <div v-if="row.entry_ip" class="entry-pin-row">
              <el-tag size="small" type="success" effect="plain" :title="row.entry_dns ? `专用 DNS: ${row.entry_dns}` : '已固定入口 IPv4'">
                入口固定 {{ row.entry_ip }}
              </el-tag>
              <el-button
                link
                size="small"
                :loading="resolvingIds.has(row.id)"
                title="通过专用 DNS 重新解析入口 IPv4"
                @click="handleResolveEntryIP(row)"
              >
                刷新IP
              </el-button>
            </div>
            <div v-else-if="row.entry_dns" class="entry-pin-row">
              <el-tag size="small" type="warning" effect="plain" :title="`专用 DNS: ${row.entry_dns}`">
                专用 DNS
              </el-tag>
              <el-button link size="small" :loading="resolvingIds.has(row.id)" @click="handleResolveEntryIP(row)">解析固定</el-button>
            </div>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="出口 IP / 地区" min-width="175">
        <template #default="{ row }">
          <div v-if="row.ip_address || formatLocation(row)" class="loc-cell">
            <span v-if="formatLocation(row)" class="loc-main">{{ formatLocation(row) }}</span>
            <span v-if="row.ip_address" class="mono dim">{{ row.ip_address }}</span>
          </div>
          <span v-else class="dim">未探测</span>
        </template>
      </el-table-column>

      <el-table-column label="关联账号" width="98">
        <template #default="{ row }">
          <el-button v-if="row.account_count > 0" link type="primary" size="small" @click="openAccountsModal(row)">
            {{ row.account_count }} 个账号
          </el-button>
          <span v-else class="dim">0 个</span>
        </template>
      </el-table-column>

      <el-table-column label="延迟 & 质量评分" prop="latency_ms" sortable="custom" min-width="165">
        <template #default="{ row }">
          <div class="latency-cell">
            <div class="latency-row">
              <el-tag v-if="row.latency_status === 'failed'" size="small" type="danger" effect="light" :title="row.latency_message">连接失败</el-tag>
              <el-tag v-else-if="typeof row.latency_ms === 'number'" size="small" :type="row.latency_ms < 250 ? 'success' : row.latency_ms < 800 ? 'warning' : 'danger'" effect="light">
                {{ row.latency_ms }} ms
              </el-tag>
              <span v-else class="dim">未测速</span>
            </div>
            <div v-if="row.quality_checked" class="quality-inline" @click="openCachedQualityReport(row)">
              <span class="grade-pill" :class="'grade-' + (row.quality_grade || 'F').toLowerCase()">{{ row.quality_grade || '-' }} · {{ row.quality_score ?? 0 }}分</span>
              <el-tag size="small" :type="qualityItemTagType(row.quality_status || '')" effect="plain">
                {{ qualityStatusLabel(row.quality_status || '') }}
              </el-tag>
            </div>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="到期 / 回退" min-width="120">
        <template #default="{ row }">
          <div class="expiry-cell">
            <span v-if="row.expires_at">{{ row.expires_at.slice(0, 10) }}</span>
            <span v-else class="dim">永久有效</span>
            <span class="dim" style="font-size: 11px">{{ fallbackLabel(row.fallback_mode) }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="状态" prop="status" sortable="custom" width="82">
        <template #default="{ row }">
          <el-tag size="small" :type="row.status === 'active' ? 'success' : 'info'" effect="light">
            {{ row.status === 'active' ? '正常' : '已停用' }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column label="操作" width="248" fixed="right">
        <template #default="{ row }">
          <div class="row-actions">
            <el-button link type="success" :loading="testingIds.has(row.id)" @click="handleTestOne(row)">测速</el-button>
            <el-button link type="primary" :loading="qualityIds.has(row.id)" @click="handleQualityOne(row, true)">质检</el-button>
            <el-button link type="primary" :icon="Edit" @click="openEditModal(row)">编辑</el-button>
            <el-button link type="danger" :icon="Delete" :disabled="row.account_count > 0" :title="row.account_count > 0 ? '仍有账号绑定此代理' : ''" @click="handleDeleteOne(row)">删除</el-button>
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
      @current-change="loadProxies"
      @size-change="() => { page = 1; loadProxies() }"
    />
  </div>

  <!-- Universal Import / Subscription Node Unpack Dialog -->
  <el-dialog
    v-model="importDialog"
    title="导入 / 拆分订阅节点到 IP 管理"
    width="min(880px, 94vw)"
    class="sakura-proxy-dialog"
    align-center
    append-to-body
    draggable
    destroy-on-close
  >
    <div class="import-hero">
      <div class="import-formats-note">
        支持<strong>任意格式</strong>直接粘贴或上传文件，系统会自动把里面的代理节点拆出来放进 IP 管理：
        <div class="format-chips">
          <span class="chip">机场订阅链接 https://...</span>
          <span class="chip">Clash / Mihomo YAML（自动读 nameserver-policy 固定入口 IP）</span>
          <span class="chip">V2Ray Base64</span>
          <span class="chip">vless / vmess / trojan / ss / hy2 / tuic / anytls</span>
          <span class="chip">sing-box / Sub2API JSON</span>
          <span class="chip">ip:port:user:pass / user:pass:ip:port / socks5://...#备注</span>
        </div>
      </div>
      <input ref="importFileRef" type="file" accept=".yaml,.yml,.txt,.json,.conf" style="display: none" @change="handleImportFileSelected" />
      <el-button :icon="FolderOpened" size="small" @click="triggerFileImport">上传本地配置文件</el-button>
    </div>

    <el-input
      v-model="importRaw"
      type="textarea"
      :rows="previewResult ? 3 : 6"
      placeholder="粘贴订阅链接（https://...）、Clash YAML 全文、Base64 订阅、vless:// / vmess:// / trojan:// / hy2:// 节点链接，或 1.2.3.4:1080:user:pass 等任意代理列表..."
      @input="previewResult = null"
    />

    <div class="import-options-grid">
      <div class="opt-item">
        <span class="opt-label">无协议头行默认协议</span>
        <el-select v-model="importDefaultProto" size="small" style="width: 120px">
          <el-option label="HTTP" value="http" />
          <el-option label="SOCKS5" value="socks5" />
          <el-option label="SOCKS5H" value="socks5h" />
          <el-option label="HTTPS" value="https" />
        </el-select>
      </div>
      <div class="opt-item opt-dns">
        <span class="opt-label">专用入口 DNS（可选）</span>
        <el-input
          v-model="importCustomDNS"
          size="small"
          clearable
          placeholder="留空自动读取 YAML 的 nameserver-policy；可填 tcp://x.x.x.x:8080"
        />
      </div>
      <div class="opt-item">
        <el-checkbox v-model="importSkipDuplicates">自动跳过已存在节点</el-checkbox>
      </div>
    </div>

    <div v-if="looksLikeSubURLInput || previewResult?.source_urls?.length" class="save-sub-row">
      <el-checkbox v-model="importSaveSub">同时保存为订阅源（方便后续一键同步更新）</el-checkbox>
      <el-input
        v-if="importSaveSub"
        v-model="importSubName"
        size="small"
        placeholder="订阅源名称（留空自动识别）"
        style="width: 220px"
      />
    </div>

    <!-- Unpacked Nodes Preview -->
    <div v-if="previewResult" class="preview-box">
      <div class="preview-header">
        <div class="preview-stats">
          <el-tag size="small" type="primary" effect="light">{{ formatDetectedLabel(previewResult.detected_format) }}</el-tag>
          <span>共拆出 <strong>{{ previewResult.total }}</strong> 个节点</span>
          <span v-if="previewResult.pinned_entry_count" class="stat-ok">· 专用 DNS 固定入口 IP <strong>{{ previewResult.pinned_entry_count }}</strong> 个</span>
          <span class="dim">· 已选 <strong>{{ selectedPreviewCount }}</strong> 个</span>
        </div>
        <div class="preview-controls">
          <el-input v-model="previewSearch" size="small" clearable placeholder="按地区/名称/协议筛选..." style="width: 190px" />
          <el-button size="small" @click="selectPreviewBatch('non_dup')">选全部新节点</el-button>
          <el-button size="small" @click="selectPreviewBatch('filtered')">选当前筛选</el-button>
          <el-button size="small" text @click="selectPreviewBatch('none')">清空</el-button>
        </div>
      </div>

      <el-alert
        v-if="previewResult.warnings?.length"
        :title="previewResult.warnings.slice(0, 3).join('；')"
        type="warning"
        show-icon
        :closable="false"
        style="margin-bottom: 10px"
      />
      <el-alert
        v-if="(previewResult.core_needed_count || 0) > 0 && !previewResult.core_status?.available"
        title="部分节点为 VLESS/VMess/Trojan/SS/Hy2/TUIC，当前未检测到 mihomo 内核（导入后请用最新 Docker 镜像或 start-host-headed.ps1 自动启用内核即可连通）"
        type="info"
        show-icon
        :closable="false"
        style="margin-bottom: 10px"
      />

      <div class="preview-table-wrap">
        <table class="preview-table">
          <thead>
            <tr>
              <th style="width: 36px">选</th>
              <th>节点名称</th>
              <th style="width: 96px">协议</th>
              <th>主机:端口</th>
              <th>特征 / 入口固定 IP</th>
              <th style="width: 72px">状态</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="{ node, index } in filteredPreviewNodes"
              :key="index"
              :class="{ 'row-checked': previewSelectedKeys.has(index), 'row-dup': node.duplicate }"
              @click="togglePreviewNode(index)"
            >
              <td>
                <input type="checkbox" :checked="previewSelectedKeys.has(index)" @click.stop="togglePreviewNode(index)" />
              </td>
              <td class="pv-name">{{ node.name }}</td>
              <td>
                <el-tag size="small" :type="protocolTagType(node.protocol)" effect="light">
                  {{ node.protocol.toUpperCase() }}
                </el-tag>
              </td>
              <td class="mono">{{ node.host }}:{{ node.port }}</td>
              <td class="pv-summary">{{ node.summary || '-' }}</td>
              <td>
                <el-tag v-if="node.duplicate" size="small" type="info" effect="plain">已存在</el-tag>
                <el-tag v-else size="small" type="success" effect="light">新节点</el-tag>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <template #footer>
      <el-button @click="importDialog = false">取消</el-button>
      <el-button :loading="parsingPreview" :disabled="!importRaw.trim()" @click="runParsePreview">
        {{ previewResult ? '重新解析预览' : '解析并拆分预览' }}
      </el-button>
      <el-button
        type="primary"
        :loading="saving"
        :disabled="!importRaw.trim() || (previewResult !== null && selectedPreviewCount === 0)"
        @click="confirmUniversalImport"
      >
        {{ previewResult ? `导入选中的 ${selectedPreviewCount} 个节点` : '一键全部拆分导入' }}
      </el-button>
    </template>
  </el-dialog>

  <!-- Saved Subscription Sources Dialog -->
  <el-dialog v-model="subsDialog" title="代理订阅源管理（一键同步拆分节点）" width="min(820px, 94vw)" class="sakura-proxy-dialog" align-center append-to-body draggable destroy-on-close>
    <div class="sub-add-bar">
      <el-input v-model="newSubForm.name" placeholder="订阅名称（可选）" style="width: 150px" />
      <el-input v-model="newSubForm.url" placeholder="粘贴机场订阅链接或代理商提取 API 链接 https://..." style="flex: 1" />
      <el-input v-model="newSubForm.custom_dns" placeholder="专用DNS(可选 如 tcp://x:8080)" style="width: 210px" />
      <el-button type="primary" :loading="addingSub" :disabled="!newSubForm.url.trim()" @click="handleAddSubscription">添加并同步</el-button>
    </div>

    <el-table v-loading="subsLoading" :data="subscriptions" size="small" empty-text="暂无保存的订阅源，可在上方粘贴订阅链接自动同步拆分节点">
      <el-table-column label="订阅名称" prop="name" min-width="140">
        <template #default="{ row }">
          <strong>{{ row.name }}</strong>
          <div v-if="row.custom_dns" class="dim" style="font-size: 11px">DNS: {{ row.custom_dns }}</div>
        </template>
      </el-table-column>
      <el-table-column label="订阅地址" min-width="200" show-overflow-tooltip>
        <template #default="{ row }">
          <code class="mono" style="font-size: 11.5px">{{ row.url }}</code>
        </template>
      </el-table-column>
      <el-table-column label="已拆节点" width="84">
        <template #default="{ row }">
          <el-button link type="primary" size="small" @click="filterBySubscription(row.id)">{{ row.node_count }} 个</el-button>
        </template>
      </el-table-column>
      <el-table-column label="最近同步" min-width="145">
        <template #default="{ row }">
          <div v-if="row.last_synced_at" style="font-size: 12px">
            <el-tag size="small" :type="row.last_status === 'error' ? 'danger' : 'success'" effect="light">
              {{ row.last_status === 'error' ? '失败' : '正常' }}
            </el-tag>
            <div class="dim">{{ new Date(row.last_synced_at).toLocaleString('zh-CN', { hour12: false }) }}</div>
            <div v-if="row.last_error" style="color: #ef4444; font-size: 11px">{{ row.last_error }}</div>
          </div>
          <span v-else class="dim">未同步</span>
        </template>
      </el-table-column>
      <el-table-column label="操作" width="160">
        <template #default="{ row }">
          <el-button link type="primary" :loading="syncingSubIds.has(row.id)" @click="handleSyncSubscription(row, false)">同步</el-button>
          <el-button link type="warning" :loading="syncingSubIds.has(row.id)" title="同步并清理已下线的未绑定节点" @click="handleSyncSubscription(row, true)">覆盖同步</el-button>
          <el-button link type="danger" @click="handleDeleteSubscription(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>
    <template #footer>
      <el-button @click="subsDialog = false">关闭</el-button>
    </template>
  </el-dialog>

  <!-- Single Create / Edit Proxy Dialog -->
  <el-dialog v-model="formDialog" :title="editingProxy ? '编辑代理节点' : '添加单个代理节点'" width="min(600px, 94vw)" class="sakura-proxy-dialog" align-center append-to-body draggable destroy-on-close>
    <div class="quick-paste-bar">
      <el-input
        v-model="quickPasteLine"
        size="small"
        clearable
        placeholder="快捷粘贴单条节点链接（vless:// / trojan:// / socks5:// / 1.2.3.4:1080:user:pass）"
      />
      <el-button size="small" :disabled="!quickPasteLine.trim()" @click="applyQuickPasteSingle">自动识别填充</el-button>
    </div>

    <el-form label-position="top" @submit.prevent="submitForm">
      <div class="form-grid">
        <el-form-item label="节点名称" required>
          <el-input v-model="form.name" maxlength="128" placeholder="例如：日本 W03 节点" />
        </el-form-item>
        <el-form-item label="协议" required>
          <el-select v-model="form.protocol" style="width: 100%" :disabled="Boolean(editingProxy && isEditingCoreNode)">
            <el-option v-for="p in ALL_PROTOCOLS" :key="p.value" :label="p.label" :value="p.value" />
          </el-select>
        </el-form-item>
      </div>
      <div class="form-grid">
        <el-form-item label="主机" required>
          <el-input v-model="form.host" placeholder="IP 或域名" />
        </el-form-item>
        <el-form-item label="端口" required>
          <el-input-number v-model="form.port" :min="1" :max="65535" :precision="0" style="width: 100%" />
        </el-form-item>
      </div>
      <div v-if="!isEditingCoreNode" class="form-grid">
        <el-form-item label="用户名（可选）">
          <el-input v-model="form.username" autocomplete="off" />
        </el-form-item>
        <el-form-item :label="editingProxy?.hasPassword ? '密码（留空保持不变）' : '密码（可选）'">
          <el-input v-model="form.password" type="password" show-password autocomplete="new-password" />
        </el-form-item>
      </div>
      <div class="form-grid">
        <el-form-item label="固定入口 IPv4（可选，写入 Mihomo hosts）">
          <el-input v-model="form.entry_ip" placeholder="例如：11.22.33.44（留空走默认解析）" />
        </el-form-item>
        <el-form-item label="专用入口 DNS（可选）">
          <el-input v-model="form.entry_dns" placeholder="例如：tcp://1.2.3.4:8080" />
        </el-form-item>
      </div>
      <div class="form-grid">
        <el-form-item label="状态">
          <el-select v-model="form.status" style="width: 100%">
            <el-option label="正常" value="active" />
            <el-option label="已停用" value="inactive" />
          </el-select>
        </el-form-item>
        <el-form-item label="到期故障回退策略">
          <el-select v-model="form.fallback_mode" style="width: 100%">
            <el-option label="不回退（暂停使用）" value="none" />
            <el-option label="切换至备用代理" value="proxy" />
            <el-option label="降级为服务器直连" value="direct" />
          </el-select>
        </el-form-item>
      </div>
      <el-form-item v-if="form.fallback_mode === 'proxy'" label="备用代理">
        <el-select v-model="form.backup_proxy_id" filterable clearable placeholder="选择备用代理" style="width: 100%">
          <el-option v-for="p in proxies.filter(x => x.id !== editingProxy?.id)" :key="p.id" :label="`${p.name} (${p.host}:${p.port})`" :value="p.id" />
        </el-select>
      </el-form-item>
      <el-form-item label="到期日期（可选，留空表示永久有效）">
        <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; width: 100%">
          <el-input v-model="form.expires_date" type="date" style="width: 190px" />
          <el-button size="small" @click="applyExpiryDays(30)">+30 天</el-button>
          <el-button size="small" @click="applyExpiryDays(90)">+90 天</el-button>
          <el-button size="small" @click="applyExpiryDays(365)">+365 天</el-button>
          <el-button v-if="form.expires_date" size="small" text @click="form.expires_date = ''">清除</el-button>
        </div>
      </el-form-item>
    </el-form>

    <template #footer>
      <el-button @click="formDialog = false">取消</el-button>
      <el-button type="primary" :loading="saving" @click="submitForm">
        {{ editingProxy ? '保存更新' : '创建节点' }}
      </el-button>
    </template>
  </el-dialog>

  <!-- Quality Check Report Dialog -->
  <el-dialog v-model="qualityDialog" :title="qualityReportTitle" width="min(700px, 94vw)" class="sakura-proxy-dialog" align-center append-to-body draggable destroy-on-close>
    <div v-if="qualityReport" class="quality-report">
      <div class="qr-summary-card">
        <div class="qr-summary-left">
          <div class="qr-status-row">
            <el-tag :type="qualityItemTagType(qualityReport.status)" effect="dark" round>
              {{ qualityStatusLabel(qualityReport.status) }}
            </el-tag>
            <span class="qr-summary-text">{{ qualityReport.summary }}</span>
          </div>
          <div class="qr-meta-grid">
            <div><span class="dim">出口 IP：</span><code class="mono">{{ qualityReport.exit_ip || '-' }}</code></div>
            <div><span class="dim">归属地区：</span><span>{{ [qualityReport.country, qualityReport.region, qualityReport.city].filter(Boolean).join(' · ') || qualityReport.country_code || '-' }}</span></div>
            <div><span class="dim">基础延迟：</span><strong>{{ typeof qualityReport.base_latency_ms === 'number' ? `${qualityReport.base_latency_ms} ms` : '-' }}</strong></div>
            <div><span class="dim">检测时间：</span><span>{{ new Date(qualityReport.checked_at * 1000).toLocaleString('zh-CN', { hour12: false }) }}</span></div>
          </div>
        </div>
        <div class="qr-score-box" :class="'grade-' + (qualityReport.grade || 'F').toLowerCase()">
          <div class="qr-score-num">{{ qualityReport.score }}</div>
          <div class="qr-score-grade">等级 {{ qualityReport.grade }}</div>
        </div>
      </div>

      <el-table :data="qualityReport.items" size="small" border>
        <el-table-column label="检测目标" min-width="150">
          <template #default="{ row }"><strong>{{ targetLabel(row.target) }}</strong></template>
        </el-table-column>
        <el-table-column label="结果" width="96">
          <template #default="{ row }">
            <el-tag size="small" :type="qualityItemTagType(row.status)" effect="light">{{ qualityStatusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="HTTP" width="76">
          <template #default="{ row }"><span class="mono">{{ row.http_status || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="延迟" width="90">
          <template #default="{ row }"><span class="mono">{{ typeof row.latency_ms === 'number' ? `${row.latency_ms} ms` : '-' }}</span></template>
        </el-table-column>
        <el-table-column label="说明" min-width="190">
          <template #default="{ row }">
            <span>{{ row.message || '-' }}</span>
            <span v-if="row.cf_ray" class="mono dim" style="margin-left: 6px">(cf-ray: {{ row.cf_ray }})</span>
          </template>
        </el-table-column>
      </el-table>
    </div>
    <template #footer>
      <el-button @click="qualityDialog = false">关闭</el-button>
    </template>
  </el-dialog>

  <!-- Bound Accounts Dialog -->
  <el-dialog v-model="accountsDialog" :title="`关联账号：${accountsProxy?.name || ''}`" width="min(580px, 94vw)" class="sakura-proxy-dialog" align-center append-to-body draggable destroy-on-close>
    <el-table v-loading="accountsLoading" :data="proxyAccounts" size="small" empty-text="暂无账号绑定此代理">
      <el-table-column prop="name" label="账号名称" min-width="180" />
      <el-table-column label="平台 / 类型" width="140">
        <template #default="{ row }">
          <el-tag size="small" effect="light">{{ row.platform }}</el-tag>
          <span class="dim" style="margin-left: 6px; font-size: 12px">{{ row.type }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="notes" label="备注" min-width="140" show-overflow-tooltip />
    </el-table>
    <template #footer>
      <el-button @click="accountsDialog = false">关闭</el-button>
    </template>
  </el-dialog>

  <!-- Export Dialog -->
  <el-dialog v-model="exportDialog" title="导出代理配置" width="min(600px, 94vw)" class="sakura-proxy-dialog" align-center append-to-body draggable destroy-on-close>
    <el-input v-model="exportJson" type="textarea" :rows="10" readonly />
    <template #footer>
      <el-button @click="exportDialog = false">关闭</el-button>
      <el-button @click="downloadExport">下载 JSON</el-button>
      <el-button type="primary" @click="copyText(exportJson, '代理配置')">复制 JSON</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.core-status-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 16px; margin-bottom: 14px; border-radius: 10px; font-size: 12.5px; border: 1px solid var(--border); background: var(--panel); flex-wrap: wrap; }
.core-ready { border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.06); }
.core-missing { border-color: rgba(245, 158, 11, 0.4); background: rgba(245, 158, 11, 0.08); }
.core-status-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.core-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.dot-ok { background: #10b981; box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.2); }
.dot-warn { background: #f59e0b; box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.2); }

.sub2-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 20px; border-bottom: 1px solid var(--border-subtle); }
.sub2-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; flex: 1; min-width: 240px; }
.filter-search { width: 250px; }
.filter-select { width: 136px; }
.filter-select-wide { width: 160px; }
.filter-select-sm { width: 112px; }
.sub2-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

.name-cell { display: flex; flex-direction: column; gap: 3px; }
.name-title { font-weight: 600; color: var(--text); }
.source-badge { display: inline-flex; align-self: flex-start; font-size: 11px; padding: 1px 6px; border-radius: 5px; background: var(--panel-2); color: var(--text-muted); border: 1px solid var(--border-subtle); }

.addr-col { display: flex; flex-direction: column; gap: 3px; }
.addr-cell { display: inline-flex; align-items: center; gap: 4px; }
.entry-pin-row { display: inline-flex; align-items: center; gap: 4px; }

.loc-cell, .latency-cell, .expiry-cell { display: flex; flex-direction: column; gap: 2px; line-height: 1.35; font-size: 12.5px; }
.loc-main { font-weight: 500; color: var(--text); }
.latency-row { display: flex; align-items: center; gap: 6px; }
.quality-inline { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; margin-top: 2px; }
.grade-pill { display: inline-flex; align-items: center; padding: 1px 7px; border-radius: 6px; font-size: 11.5px; font-weight: 700; font-variant-numeric: tabular-nums; }
.grade-a { background: rgba(16, 185, 129, 0.14); color: #059669; }
.grade-b { background: rgba(59, 130, 246, 0.14); color: #2563eb; }
.grade-c { background: rgba(245, 158, 11, 0.15); color: #b45309; }
.grade-d, .grade-f { background: rgba(239, 68, 68, 0.14); color: #dc2626; }
:global(html.dark) .grade-a { color: #34d399; }
:global(html.dark) .grade-b { color: #60a5fa; }
:global(html.dark) .grade-c { color: #fbbf24; }
:global(html.dark) .grade-d, :global(html.dark) .grade-f { color: #f87171; }

.import-hero { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.import-formats-note { font-size: 12.5px; color: var(--text-muted); line-height: 1.5; }
.format-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
.chip { font-size: 11px; padding: 2px 7px; border-radius: 6px; background: var(--panel-2); border: 1px solid var(--border); color: var(--text); }

.import-options-grid { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 12px; }
.opt-item { display: flex; align-items: center; gap: 8px; }
.opt-dns { flex: 1; min-width: 260px; }
.opt-label { font-size: 12px; color: var(--text-muted); white-space: nowrap; }
.save-sub-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 10px; padding: 8px 12px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--border-subtle); }

.preview-box { margin-top: 14px; border: 1px solid var(--border); border-radius: 10px; padding: 12px; background: var(--panel-2); }
.preview-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 10px; }
.preview-stats { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px; }
.stat-ok { color: #059669; }
:global(html.dark) .stat-ok { color: #34d399; }
.preview-controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.preview-table-wrap { max-height: min(360px, 40vh); overflow: auto; border: 1px solid var(--border-subtle); border-radius: 8px; background: var(--panel); }

:global(.sakura-proxy-dialog) {
  max-height: 88vh;
  display: flex;
  flex-direction: column;
  margin: 0 auto !important;
}
:global(.sakura-proxy-dialog .el-dialog__header),
:global(.sakura-proxy-dialog .el-dialog__footer) {
  flex-shrink: 0;
}
:global(.sakura-proxy-dialog .el-dialog__body) {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding-top: 12px;
  padding-bottom: 12px;
}
.preview-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.preview-table th, .preview-table td { padding: 6px 8px; text-align: left; border-bottom: 1px solid var(--border-subtle); }
.preview-table th { position: sticky; top: 0; background: var(--panel-2); font-weight: 600; z-index: 1; }
.preview-table tbody tr { cursor: pointer; }
.preview-table tbody tr:hover { background: rgba(99, 102, 241, 0.06); }
.preview-table tbody tr.row-checked { background: rgba(16, 185, 129, 0.06); }
.preview-table tbody tr.row-dup { opacity: 0.72; }
.pv-name { font-weight: 500; max-width: 210px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pv-summary { color: var(--text-muted); font-size: 11.5px; }

.sub-add-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.quick-paste-bar { display: flex; gap: 8px; margin-bottom: 14px; padding: 10px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--border-subtle); }

.quality-report { display: flex; flex-direction: column; gap: 16px; }
.qr-summary-card { display: flex; justify-content: space-between; align-items: center; gap: 16px; padding: 16px 18px; border-radius: 12px; background: var(--panel-2); border: 1px solid var(--border); }
.qr-summary-left { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 10px; }
.qr-status-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.qr-summary-text { font-size: 13.5px; font-weight: 500; color: var(--text); }
.qr-meta-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 16px; font-size: 12.5px; }
.qr-score-box { width: 88px; height: 88px; border-radius: 14px; display: flex; flex-direction: column; align-items: center; justify-content: center; flex-shrink: 0; }
.qr-score-num { font-size: 28px; font-weight: 800; line-height: 1.1; font-variant-numeric: tabular-nums; }
.qr-score-grade { font-size: 12px; font-weight: 600; margin-top: 2px; }
</style>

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
  Monitor,
  Plus,
  Refresh,
  Search,
  Upload
} from '@element-plus/icons-vue'
import {
  api,
  type Sub2ProxyAccountSummary,
  type Sub2ProxyItem,
  type Sub2ProxyQualityResult
} from '../api/client'
import { usePersistedRef } from '../utils/prefs'

const loading = ref(false)
const saving = ref(false)
const error = ref('')
const proxies = ref<Sub2ProxyItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = usePersistedRef<number>('sub2.proxies.page_size', 20, (v): v is number => typeof v === 'number' && v > 0)
const selectedRows = ref<Sub2ProxyItem[]>([])
const selectedIds = computed(() => selectedRows.value.map(r => r.id))

const filters = reactive({
  search: '',
  protocol: '',
  status: ''
})
const sortState = reactive<{ sort_by: string; sort_order: 'asc' | 'desc' }>({
  sort_by: 'id',
  sort_order: 'desc'
})

// Testing & Quality check state
const testingIds = ref<Set<number>>(new Set())
const qualityIds = ref<Set<number>>(new Set())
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

// Create / Edit modal
const formDialog = ref(false)
const createTab = ref<'single' | 'batch'>('single')
const editingProxy = ref<Sub2ProxyItem | null>(null)
const batchText = ref('')
const form = reactive({
  name: '',
  protocol: 'http' as 'http' | 'https' | 'socks5' | 'socks5h',
  host: '',
  port: 8080,
  username: '',
  password: '',
  status: 'active' as 'active' | 'inactive',
  expires_date: '',
  fallback_mode: 'none' as 'none' | 'proxy' | 'direct',
  backup_proxy_id: undefined as number | undefined,
  expiry_warn_days: 7
})

// Import / Export modal
const importDialog = ref(false)
const importRaw = ref('')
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
  createTab.value = 'single'
  batchText.value = ''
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
  formDialog.value = true
}

function openEditModal(row: Sub2ProxyItem) {
  editingProxy.value = row
  createTab.value = 'single'
  form.name = row.name
  form.protocol = (['http', 'https', 'socks5', 'socks5h'].includes(row.protocol) ? row.protocol : 'http') as typeof form.protocol
  form.host = row.host
  form.port = row.port
  form.username = row.username || ''
  form.password = ''
  form.status = row.status === 'inactive' ? 'inactive' : 'active'
  form.expires_date = row.expires_at ? row.expires_at.slice(0, 10) : ''
  form.fallback_mode = (['none', 'proxy', 'direct'].includes(row.fallback_mode) ? row.fallback_mode : 'none') as typeof form.fallback_mode
  form.backup_proxy_id = row.backup_proxy_id ?? undefined
  form.expiry_warn_days = row.expiry_warn_days ?? 7
  formDialog.value = true
}

function applyExpiryDays(days: number) {
  const d = new Date()
  d.setDate(d.getDate() + days)
  form.expires_date = d.toISOString().slice(0, 10)
}

async function submitForm() {
  if (saving.value) return
  if (!editingProxy.value && createTab.value === 'batch') {
    if (!batchText.value.trim()) {
      ElMessage.warning('请粘贴至少一行代理地址')
      return
    }
    saving.value = true
    try {
      const res = await api.batchCreateProxies({ text: batchText.value })
      formDialog.value = false
      ElMessage.success(`批量添加完成：成功 ${res.created} 条${res.skipped > 0 ? `，跳过 ${res.skipped} 条` : ''}`)
      await loadProxies()
    } catch (e) {
      ElMessage.error((e as Error).message)
    } finally {
      saving.value = false
    }
    return
  }

  if (!form.name.trim() || !form.host.trim() || !form.port) {
    ElMessage.warning('请填写代理名称、主机和端口')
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
      protocol: form.protocol as 'http' | 'socks5',
      host: form.host.trim(),
      port: form.port,
      username: form.username.trim() || null,
      password: form.password || undefined,
      status: form.status,
      expires_at: expiresAt,
      fallback_mode: form.fallback_mode,
      backup_proxy_id: form.fallback_mode === 'proxy' ? (form.backup_proxy_id ?? null) : null,
      expiry_warn_days: form.expiry_warn_days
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
    await loadProxies()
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
    await loadProxies()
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
    ElMessage.success(`已完成 ${targets.length} 个代理的连通性测试`)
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
    ElMessage.success(`已完成 ${targets.length} 个代理的 AI 目标质量检测`)
  } finally {
    batchQualityChecking.value = false
  }
}

async function handleDeleteOne(row: Sub2ProxyItem) {
  try {
    await ElMessageBox.confirm(`确定删除代理「${row.name}」？`, '删除代理', { type: 'warning' })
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

async function submitImport() {
  if (!importRaw.value.trim()) return
  saving.value = true
  try {
    const res = await api.importProxiesData(importRaw.value)
    importDialog.value = false
    importRaw.value = ''
    ElMessage.success(`导入完成：新增 ${res.created} 条${res.skipped ? `，跳过 ${res.skipped} 条` : ''}`)
    await loadProxies()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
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

onMounted(loadProxies)
</script>

<template>
  <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />

  <div class="panel">
    <!-- Sub2API Proxies Toolbar -->
    <div class="sub2-toolbar">
      <div class="sub2-filters">
        <el-input
          v-model="filters.search"
          placeholder="搜索代理名称、地址、出口 IP 或地区"
          :prefix-icon="Search"
          clearable
          class="filter-search"
          @input="debouncedLoad"
        />
        <el-select v-model="filters.protocol" placeholder="全部协议" clearable class="filter-select" @change="handleFilterChange">
          <el-option label="HTTP" value="http" />
          <el-option label="HTTPS" value="https" />
          <el-option label="SOCKS5" value="socks5" />
          <el-option label="SOCKS5H" value="socks5h" />
        </el-select>
        <el-select v-model="filters.status" placeholder="全部状态" clearable class="filter-select" @change="handleFilterChange">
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
        <el-button :icon="Upload" @click="importDialog = true">导入</el-button>
        <el-button :icon="Download" @click="openExportModal">{{ selectedIds.length ? `导出选中 (${selectedIds.length})` : '导出' }}</el-button>
        <el-button type="primary" :icon="Plus" @click="openCreateModal">添加代理</el-button>
      </div>
    </div>

    <!-- Sub2API Proxies Table -->
    <el-table
      v-loading="loading"
      :data="proxies"
      row-key="id"
      class="sub2-table"
      empty-text="暂无出站代理，点击「添加代理」或「直连 IP 检测」查看本机出口质量"
      @sort-change="handleSortChange"
      @selection-change="selectedRows = $event"
    >
      <el-table-column type="selection" width="44" />

      <el-table-column label="名称" prop="name" sortable="custom" min-width="150">
        <template #default="{ row }">
          <strong class="name-title">{{ row.name }}</strong>
        </template>
      </el-table-column>

      <el-table-column label="协议" prop="protocol" sortable="custom" width="96">
        <template #default="{ row }">
          <el-tag size="small" :type="row.protocol?.startsWith('socks5') ? 'primary' : 'info'" effect="light">
            {{ (row.protocol || 'http').toUpperCase() }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column label="代理地址" min-width="195">
        <template #default="{ row }">
          <div class="addr-cell">
            <code class="mono">{{ row.host }}:{{ row.port }}</code>
            <el-button link :icon="CopyDocument" size="small" title="复制代理地址" @click="copyProxyUrl(row)" />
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

      <el-table-column label="关联账号" width="102">
        <template #default="{ row }">
          <el-button v-if="row.account_count > 0" link type="primary" size="small" @click="openAccountsModal(row)">
            {{ row.account_count }} 个账号
          </el-button>
          <span v-else class="dim">0 个</span>
        </template>
      </el-table-column>

      <el-table-column label="延迟 & 质量评分" prop="latency_ms" sortable="custom" min-width="170">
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

      <el-table-column label="到期 / 回退" min-width="130">
        <template #default="{ row }">
          <div class="expiry-cell">
            <span v-if="row.expires_at">{{ row.expires_at.slice(0, 10) }}</span>
            <span v-else class="dim">永久有效</span>
            <span class="dim" style="font-size: 11px">{{ fallbackLabel(row.fallback_mode) }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="状态" prop="status" sortable="custom" width="84">
        <template #default="{ row }">
          <el-tag size="small" :type="row.status === 'active' ? 'success' : 'info'" effect="light">
            {{ row.status === 'active' ? '正常' : '已停用' }}
          </el-tag>
        </template>
      </el-table-column>

      <el-table-column label="操作" width="252" fixed="right">
        <template #default="{ row }">
          <div class="row-actions">
            <el-button link type="success" :loading="testingIds.has(row.id)" @click="handleTestOne(row)">测速</el-button>
            <el-button link type="primary" :loading="qualityIds.has(row.id)" @click="handleQualityOne(row, true)">质量检测</el-button>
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

  <!-- Create / Edit Proxy Dialog (Sub2API style: Single + Batch) -->
  <el-dialog v-model="formDialog" :title="editingProxy ? '编辑代理' : '添加代理'" width="min(560px, 94vw)" destroy-on-close>
    <div v-if="!editingProxy" style="margin-bottom: 16px">
      <el-radio-group v-model="createTab">
        <el-radio-button value="single">标准添加</el-radio-button>
        <el-radio-button value="batch">批量粘贴添加</el-radio-button>
      </el-radio-group>
    </div>

    <div v-if="!editingProxy && createTab === 'batch'">
      <p class="form-hint">每行一条代理地址，支持 <code>http://host:port</code>、<code>http://user:pass@host:port</code>、<code>socks5://host:port</code>、<code>socks5h://...</code></p>
      <el-input
        v-model="batchText"
        type="textarea"
        :rows="7"
        placeholder="http://127.0.0.1:7890&#10;socks5://user:pass@1.2.3.4:1080"
      />
    </div>

    <el-form v-else label-position="top" @submit.prevent="submitForm">
      <div class="form-grid">
        <el-form-item label="代理名称" required>
          <el-input v-model="form.name" maxlength="128" placeholder="例如：日本 W03 节点" />
        </el-form-item>
        <el-form-item label="协议" required>
          <el-select v-model="form.protocol" style="width: 100%">
            <el-option label="HTTP" value="http" />
            <el-option label="HTTPS" value="https" />
            <el-option label="SOCKS5" value="socks5" />
            <el-option label="SOCKS5H" value="socks5h" />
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
      <div class="form-grid">
        <el-form-item label="用户名（可选）">
          <el-input v-model="form.username" autocomplete="off" />
        </el-form-item>
        <el-form-item :label="editingProxy?.hasPassword ? '密码（留空保持不变）' : '密码（可选）'">
          <el-input v-model="form.password" type="password" show-password autocomplete="new-password" />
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
        {{ editingProxy ? '保存更新' : createTab === 'batch' ? '开始批量添加' : '创建代理' }}
      </el-button>
    </template>
  </el-dialog>

  <!-- Sub2API Proxy & Direct IP Quality Check Report Dialog -->
  <el-dialog v-model="qualityDialog" :title="qualityReportTitle" width="min(680px, 95vw)" destroy-on-close>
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
  <el-dialog v-model="accountsDialog" :title="`关联账号：${accountsProxy?.name || ''}`" width="min(560px, 94vw)" destroy-on-close>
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

  <!-- Import / Export Dialogs -->
  <el-dialog v-model="importDialog" title="导入代理配置" width="min(560px, 94vw)" destroy-on-close>
    <p class="form-hint">支持 Sub2API 导出的代理 JSON 或每行一条代理 URL。</p>
    <el-input v-model="importRaw" type="textarea" :rows="7" placeholder="粘贴代理 JSON 或代理 URL 列表" />
    <template #footer>
      <el-button @click="importDialog = false">取消</el-button>
      <el-button type="primary" :loading="saving" :disabled="!importRaw.trim()" @click="submitImport">确认导入</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="exportDialog" title="导出代理配置" width="min(560px, 94vw)" destroy-on-close>
    <el-input v-model="exportJson" type="textarea" :rows="10" readonly />
    <template #footer>
      <el-button @click="exportDialog = false">关闭</el-button>
      <el-button @click="downloadExport">下载 JSON</el-button>
      <el-button type="primary" @click="copyText(exportJson, '代理配置')">复制 JSON</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.sub2-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 20px; border-bottom: 1px solid var(--border-subtle); }
.sub2-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; flex: 1; min-width: 240px; }
.filter-search { width: 240px; }
.filter-select { width: 128px; }
.sub2-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.name-title { font-weight: 600; color: var(--text); }
.addr-cell { display: inline-flex; align-items: center; gap: 4px; }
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

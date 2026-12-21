<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Coin, CopyDocument, DataAnalysis, Key, Plus, Refresh, Search, Tickets } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { portal, type PortalKey, type PortalUsage } from '../api/client'
import { displayTime } from '../api/display'

const route = useRoute()
const router = useRouter()
const view = computed(() => route.name)
const keys = ref<PortalKey[]>([])
const usage = ref<PortalUsage>()
const balanceMicro = ref<number>()
const error = ref('')
const loading = ref(false)
const page = ref(1)
const search = ref('')
const statusFilter = ref('')
const keyFilter = ref<number>()
const dateRange = ref<[string, string] | null>(null)
const showConnection = ref(false)
const showCreate = ref(false)
const keyGroups = ref<{ id: number; name: string }[]>([])
const newKeyName = ref('')
const newKeyGroup = ref<number>()
const creating = ref(false)
const createError = ref('')

async function openCreate() {
  newKeyName.value = ''
  newKeyGroup.value = undefined
  createError.value = ''
  try {
    keyGroups.value = (await portal.groups()).data
    if (keyGroups.value.length === 1) newKeyGroup.value = keyGroups.value[0]?.id
    showCreate.value = true
  } catch (e) { handleError(e) }
}

async function createKey() {
  if (creating.value || !newKeyName.value.trim() || newKeyGroup.value == null) return
  creating.value = true
  createError.value = ''
  try {
    connection.value = await portal.createKey(newKeyName.value.trim(), newKeyGroup.value)
    showCreate.value = false
    showConnection.value = true
    await load()
  } catch (e) {
    const message = (e as Error).message
    if (message === 'UNAUTHORIZED') handleError(e)
    else createError.value = message
  } finally { creating.value = false }
}
const connection = ref<{ apiKey: string; models: string[] }>()
const endpoint = `${window.location.origin}/v1`
const number = new Intl.NumberFormat('zh-CN')
const cost = (micro: number) => `$${(micro / 1000000).toFixed(6)}`
const enabled = (key: PortalKey) => key.managed && key.status === 1 && (!key.expires_at || key.expires_at * 1000 > Date.now())
const keyState = (key: PortalKey) =>
  !key.managed ? '已撤销'
  : key.expires_at && key.expires_at * 1000 <= Date.now() ? '已过期'
  : !key.status ? '已停用'
  : '启用'
const activeKeys = computed(() => keys.value.filter(enabled).length)
const visibleKeys = computed(() => keys.value.filter(key =>
  [key.name, key.prefix].some(text => text.toLowerCase().includes(search.value.trim().toLowerCase())) &&
  (!statusFilter.value || keyState(key) === statusFilter.value)))
const days = Array.from({ length: 7 }, (_, i) => {
  const day = new Date()
  day.setDate(day.getDate() - (6 - i))
  return `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`
})
const trend = computed(() => days.map(day => ({ day, requests: usage.value?.daily.find(row => row.day === day)?.requests ?? 0 })))
const peak = computed(() => Math.max(1, ...trend.value.map(row => row.requests)))
const totalTokens = computed(() => (usage.value?.summary.input_tokens ?? 0) + (usage.value?.summary.output_tokens ?? 0))
let loadId = 0

function handleError(e: unknown) {
  const message = (e as Error).message
  if (message === 'UNAUTHORIZED') void router.replace('/login')
  else error.value = message
}

async function load() {
  const id = ++loadId
  loading.value = true
  error.value = ''
  const board = view.value === 'portal-dashboard'
  const filters = board ? { from: days[0], to: days[6], trend: true }
    : { from: dateRange.value?.[0], to: dateRange.value?.[1], keyId: keyFilter.value }
  try {
    const [list, result, balance] = await Promise.all([
      portal.keys(), view.value === 'portal-keys' ? null : portal.usage(board ? 1 : page.value, filters),
      board ? portal.balance() : null
    ])
    if (id !== loadId) return
    keys.value = list.data
    usage.value = result ?? undefined
    if (balance) balanceMicro.value = balance.balance_micro
  } catch (e) {
    if (id === loadId) handleError(e)
  } finally {
    if (id === loadId) loading.value = false
  }
}

function applyFilters() {
  if (page.value === 1) void load()
  else page.value = 1
}

function resetFilters() {
  keyFilter.value = undefined
  dateRange.value = null
  applyFilters()
}

async function copy(text: string, message: string) {
  await navigator.clipboard.writeText(text)
  ElMessage.success(message)
}

function copyEndpoint() {
  void copy(endpoint, '已复制网关地址').catch(handleError)
}

async function useKey(key: PortalKey, copyKey = false) {
  try {
    const result = await portal.useKey(key.id)
    if (copyKey) await copy(result.apiKey, '已复制 API 密钥')
    else {
      connection.value = result
      showConnection.value = true
    }
  } catch (e) { handleError(e) }
}

function copyConnectionKey() {
  if (connection.value) void copy(connection.value.apiKey, '已复制 API 密钥').catch(handleError)
}

async function revokeKey(key: PortalKey) {
  try { await ElMessageBox.confirm(`撤销「${key.name}」后，使用此密钥的客户端将无法调用。`, '撤销密钥', { type: 'warning' }) }
  catch { return }
  try {
    await portal.revokeKey(key.id)
    ElMessage.success('密钥已撤销')
    await load()
  } catch (e) { handleError(e) }
}

watch(view, () => {
  usage.value = undefined
  showConnection.value = false
  void load()
}, { immediate: true })
watch(page, () => { if (view.value === 'portal-usage') void load() })
</script>

<template>
  <section class="workspace-page portal-workspace">
    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />
    <template v-if="view === 'portal-dashboard'">
      <div class="page-heading">
        <div><h1>仪表盘</h1><p>近 7 天的请求、用量和费用</p></div>
        <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      </div>
      <div class="console-metrics" v-loading="loading">
        <div class="console-metric"><span class="metric-icon teal"><el-icon><Key /></el-icon></span><div><div>有效密钥</div><strong>{{ activeKeys }} <small>/ {{ keys.length }}</small></strong></div></div>
        <div class="console-metric"><span class="metric-icon blue"><el-icon><DataAnalysis /></el-icon></span><div><div>请求数</div><strong>{{ number.format(usage?.summary.requests ?? 0) }}</strong></div></div>
        <div class="console-metric"><span class="metric-icon violet"><el-icon><Tickets /></el-icon></span><div><div>Token 用量</div><strong>{{ number.format(totalTokens) }}</strong></div></div>
        <div class="console-metric"><span class="metric-icon amber"><el-icon><Coin /></el-icon></span><div><div>消费（USD）</div><strong>{{ cost(usage?.summary.cost_micro ?? 0) }}</strong></div></div>
      </div>
      <div class="portal-dashboard-grid">
        <section class="console-card trend-card">
          <div class="console-card-head"><h2>请求趋势</h2><router-link to="/portal/usage">使用记录</router-link></div>
          <div class="portal-trend" role="list" aria-label="近 7 天每日请求数">
            <div v-for="bar in trend" :key="bar.day" class="portal-trend-column" role="listitem" :aria-label="`${bar.day}，${bar.requests} 次`">
              <div class="trend-track"><div class="trend-bar" :style="{ height: bar.requests ? `${bar.requests / peak * 100}%` : '2px' }" :title="`${bar.requests} 次`" /></div>
              <small>{{ bar.day.slice(5) }}</small>
            </div>
          </div>
        </section>
        <section class="console-card portal-access">
          <div class="console-card-head"><h2>API 接入</h2></div>
          <div class="portal-access-body">
            <div class="portal-balance"><span>余额（USD）</span><strong>{{ balanceMicro == null ? '—' : cost(balanceMicro) }}</strong></div>
            <div class="dim">Base URL</div>
            <div class="console-code-line"><code>{{ endpoint }}</code><el-button :icon="CopyDocument" text aria-label="复制 Base URL" @click="copyEndpoint" /></div>
            <p v-if="!activeKeys" class="dim">到「API 密钥」选择分组并创建密钥。</p>
            <router-link to="/portal/keys">查看我的 API 密钥</router-link>
          </div>
        </section>
      </div>
    </template>

    <template v-else-if="view === 'portal-keys'">
      <div class="page-heading"><div><h1>API 密钥</h1><p>所有密钥共用账户的美元余额</p></div><div class="page-actions"><el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button><el-button type="primary" :icon="Plus" @click="openCreate">创建密钥</el-button></div></div>
      <section class="console-card">
        <div class="console-toolbar">
          <el-input v-model="search" :prefix-icon="Search" placeholder="搜索名称或密钥前缀" aria-label="搜索密钥" clearable />
          <el-select v-model="statusFilter" placeholder="所有状态" aria-label="密钥状态" clearable>
            <el-option v-for="status in ['启用', '已过期', '已停用', '已撤销']" :key="status" :label="status" :value="status" />
          </el-select>
        </div>
        <el-table :data="visibleKeys" :empty-text="keys.length ? '没有匹配的密钥' : '还没有 API 密钥，点击「创建密钥」开始使用'" v-loading="loading">
          <el-table-column prop="name" label="名称" min-width="135" />
          <el-table-column prop="group_name" label="分组" min-width="112" />
          <el-table-column label="密钥" min-width="180"><template #default="{ row }"><code>{{ row.prefix }}••••</code></template></el-table-column>
          <el-table-column label="状态" min-width="96"><template #default="{ row }"><el-tag :type="enabled(row) ? 'success' : 'info'" round>{{ keyState(row) }}</el-tag></template></el-table-column>
          <el-table-column label="到期时间" min-width="145"><template #default="{ row }">{{ displayTime(row.expires_at, '无期限') }}</template></el-table-column>
          <el-table-column label="操作" min-width="195"><template #default="{ row }">
            <el-button link type="primary" :disabled="!enabled(row)" @click="useKey(row)">查看接入</el-button>
            <el-button link :disabled="!enabled(row)" @click="useKey(row, true)">复制</el-button>
            <el-button link type="danger" :disabled="!row.managed" @click="revokeKey(row)">撤销</el-button>
          </template></el-table-column>
        </el-table>
      </section>
    </template>

    <template v-else>
      <div class="page-heading"><div><h1>使用记录</h1><p>按时间和 API 密钥查看请求明细</p></div></div>
      <section class="console-card usage-filters">
        <div class="console-toolbar">
          <el-select v-model="keyFilter" placeholder="所有 API 密钥" aria-label="筛选 API 密钥" clearable>
            <el-option v-for="key in keys" :key="key.id" :label="key.name" :value="key.id" />
          </el-select>
          <el-date-picker v-model="dateRange" class="console-date-range" type="daterange" :editable="false" value-format="YYYY-MM-DD" start-placeholder="开始日期" end-placeholder="结束日期" />
          <el-button type="primary" :icon="Search" :loading="loading" @click="applyFilters">查询</el-button>
          <el-button @click="resetFilters">重置</el-button>
        </div>
      </section>
      <div v-if="usage" class="portal-usage-summary">
        <span>请求 <strong>{{ number.format(usage.summary.requests) }}</strong></span>
        <span>输入 Token <strong>{{ number.format(usage.summary.input_tokens) }}</strong></span>
        <span>输出 Token <strong>{{ number.format(usage.summary.output_tokens) }}</strong></span>
        <span>费用 <strong>{{ cost(usage.summary.cost_micro) }}</strong></span>
      </div>
      <section class="console-card">
        <el-table :data="usage?.data ?? []" empty-text="暂无符合条件的调用记录" v-loading="loading">
          <el-table-column label="时间" min-width="151"><template #default="{ row }">{{ displayTime(row.created_at_epoch) }}</template></el-table-column>
          <el-table-column prop="key_name" label="API 密钥" min-width="118" />
          <el-table-column prop="virtual_model" label="模型" min-width="133" />
          <el-table-column prop="input_tokens" label="输入" min-width="70" />
          <el-table-column prop="output_tokens" label="输出" min-width="70" />
          <el-table-column label="费用" min-width="102"><template #default="{ row }">{{ cost(row.cost_micro) }}</template></el-table-column>
          <el-table-column label="状态" min-width="78"><template #default="{ row }"><el-tag :type="row.status_code < 400 ? 'success' : 'danger'" round>{{ row.status_code }}</el-tag></template></el-table-column>
        </el-table>
        <el-pagination v-if="usage && usage.summary.requests > usage.size" v-model:current-page="page" class="management-count" :page-size="usage.size" :total="usage.summary.requests" layout="prev, pager, next" />
      </section>
    </template>

    <el-dialog v-model="showCreate" title="创建 API 密钥" width="min(480px, 94vw)" destroy-on-close>
      <el-form label-position="top" @submit.prevent="createKey">
        <el-alert v-if="!keyGroups.length" title="暂无可用分组，请联系管理员启用分组及模型定价。" type="warning" :closable="false" />
        <el-form-item label="密钥名称"><el-input v-model="newKeyName" aria-label="密钥名称" maxlength="64" placeholder="例如：本机客户端" /></el-form-item>
        <el-form-item label="分组">
          <el-select v-model="newKeyGroup" aria-label="分组" placeholder="选择可用分组" filterable>
            <el-option v-for="group in keyGroups" :key="group.id" :label="group.name" :value="group.id" />
          </el-select>
        </el-form-item>
        <el-alert v-if="createError" :title="createError" type="error" :closable="false" />
      </el-form>
      <template #footer><el-button :disabled="creating" @click="showCreate = false">取消</el-button><el-button type="primary" :loading="creating" :disabled="!newKeyName.trim() || newKeyGroup == null" @click="createKey">创建</el-button></template>
    </el-dialog>
    <el-dialog v-model="showConnection" title="接入信息" width="min(540px, 94vw)" destroy-on-close @closed="connection = undefined">
      <el-form v-if="connection" label-position="top">
        <el-form-item label="Base URL"><el-input :model-value="endpoint" readonly><template #append><el-button :icon="CopyDocument" aria-label="复制 Base URL" @click="copyEndpoint" /></template></el-input></el-form-item>
        <el-form-item label="API Key"><el-input :model-value="connection.apiKey" type="password" show-password readonly><template #append><el-button :icon="CopyDocument" aria-label="复制 API Key" @click="copyConnectionKey" /></template></el-input></el-form-item>
        <el-form-item label="可用模型">{{ connection.models.join('、') || '暂无可用模型' }}</el-form-item>
      </el-form>
    </el-dialog>
  </section>
</template>

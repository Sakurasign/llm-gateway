<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Refresh, Search, Switch } from '@element-plus/icons-vue'
import { api } from '../api/client'
import { displayTime } from '../api/display'
import type { CodexDesktopAccount, CodexAccountStatus } from '../api/types'

const accounts = ref<CodexDesktopAccount[]>([])
const quotas = ref<Record<number, { data?: CodexAccountStatus; loading?: boolean; error?: string }>>(Object.create(null))
const search = ref('')
const page = ref(1)
const pageSize = 12
const loading = ref(false)
const switching = ref<number>()
const error = ref('')
const authDialog = ref(false)
const authBusy = ref(false)
const authorization = ref<{ url: string; state: string }>()
const callback = ref('')
const reauthId = ref<number>()
const resetDialog = ref(false)
const resetTarget = ref<{ account: CodexDesktopAccount; creditId: string; count: number }>()
const resetting = ref<number>()
const filtered = computed(() => accounts.value.filter(row => [row.name, plan(row)].some(
  value => value?.toLowerCase().includes(search.value.trim().toLowerCase()))))
const displayed = computed(() => filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize))
const plan = (row: CodexDesktopAccount) => quotas.value[row.id]?.data?.planType ?? row.plan
const remaining = (used: number | null) => used == null ? null : Math.round((100 - Math.max(0, Math.min(100, used))) * 100) / 100
const credits = (id: number) => quotas.value[id]?.data?.resetCredits

function remainingTone(used: number | null): 'ok' | 'warn' | 'danger' {
  const rem = remaining(used)
  if (rem == null || rem > 50) return 'ok'
  if (rem > 20) return 'warn'
  return 'danger'
}

function formatCompact(n: number) {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`
  return String(n)
}

function formatCostShort(costMicro: number) {
  const usd = costMicro / 1_000_000
  if (usd > 0 && usd < 0.01) return usd.toFixed(4)
  return usd.toFixed(2)
}

function estimatedWindowCost(usedPercent: number | null, costMicro?: number) {
  if (!usedPercent || usedPercent <= 0 || !costMicro || costMicro <= 0) return null
  const total = (costMicro / 1_000_000) / (usedPercent / 100)
  return Number.isFinite(total) && total > 0 ? total.toFixed(2) : null
}

function subscriptionExpiryInfo(expiresAt?: number | null) {
  if (!expiresAt || expiresAt <= 0) return null
  const d = new Date(expiresAt * 1000)
  if (Number.isNaN(d.getTime())) return null
  const dateText = d.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
  const diffDays = Math.ceil((expiresAt * 1000 - Date.now()) / 86_400_000)
  if (diffDays <= 0) return { text: `订阅已到期 · ${dateText}`, tone: 'danger' as const }
  if (diffDays <= 7) return { text: `订阅到期 ${dateText}（剩 ${diffDays} 天）`, tone: 'warn' as const }
  return { text: `订阅到期 ${dateText}（剩 ${diffDays} 天）`, tone: 'normal' as const }
}

function windowLabel(seconds: number) {
  const minutes = Math.round(seconds / 60)
  if (minutes === 10080) return '每周额度'
  return minutes >= 60 && minutes % 60 === 0 ? `${minutes / 60} 小时额度` : `${minutes} 分钟额度`
}

function resetLabel(resetAt: number | null) {
  if (!resetAt) return '重置时间未知'
  const minutes = Math.ceil((resetAt - Date.now() / 1000) / 60)
  if (minutes <= 0) return `可刷新额度 · ${displayTime(resetAt)}`
  const parts = [Math.floor(minutes / 1440), Math.floor(minutes % 1440 / 60), minutes % 60]
  const duration = parts.map((amount, i) => amount ? `${amount}${[' 天', ' 小时', ' 分钟'][i]}` : '').filter(Boolean).join(' ')
  return `${duration}后重置 · ${displayTime(resetAt)}`
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    accounts.value = (await api.codexDesktopAccounts()).data
    quotas.value = Object.create(null)
    page.value = Math.min(page.value, Math.max(1, Math.ceil(filtered.value.length / pageSize)))
  } catch (e) {
    accounts.value = []
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

async function loadQuota(accountId: number) {
  const cache = quotas.value
  if (cache[accountId]?.loading) return
  const data = cache[accountId]?.data
  cache[accountId] = { data, loading: true }
  try {
    cache[accountId] = { data: await api.codexStatus(accountId) }
  } catch (e) {
    cache[accountId] = { data, error: (e as Error).message }
  }
}

function startAuthorization(id?: number) {
  reauthId.value = id
  authorization.value = undefined
  callback.value = ''
  authDialog.value = true
}

async function generateAuthorization() {
  authBusy.value = true
  try {
    authorization.value = await api.loginCodex(reauthId.value)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    authBusy.value = false
  }
}

async function copyAuthorization() {
  if (!authorization.value) return
  try {
    await navigator.clipboard.writeText(authorization.value.url)
    ElMessage.success('已复制授权链接')
  } catch {
    ElMessage.warning('请选中授权链接手动复制')
  }
}

async function confirmAuthorization() {
  if (!authorization.value || !callback.value.trim()) return
  authBusy.value = true
  try {
    await api.confirmCodex(authorization.value.state, callback.value.trim())
    authDialog.value = false
    ElMessage.success('已保存 Codex 账号')
    await load()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    authBusy.value = false
  }
}

async function switchAccount(row: CodexDesktopAccount) {
  if (switching.value) return
  switching.value = row.id
  try {
    await ElMessageBox.confirm(`将 ${row.name} 的登录凭据应用到此电脑。请先保存工作并完全退出 Codex，应用后重新打开客户端。`,
      '切换 Codex 桌面账号', { confirmButtonText: '应用账号', cancelButtonText: '取消' })
    await api.switchCodexDesktop(row.id)
    accounts.value = accounts.value.map(account => ({ ...account, active: account.id === row.id }))
    ElMessage.success('已应用桌面登录，请打开 Codex 确认账号。')
  } catch (e) {
    if (e instanceof Error) ElMessage.error(e.message)
  } finally {
    switching.value = undefined
  }
}

function openReset(account: CodexDesktopAccount) {
  const info = credits(account.id)
  const credit = info?.options.reduce<(typeof info.options)[number] | undefined>(
    (earliest, option) => !earliest || option.expiresAt < earliest.expiresAt ? option : earliest, undefined)
  if (!credit || !info?.availableCount || quotas.value[account.id]?.error || resetting.value !== undefined) return
  resetTarget.value = { account, creditId: credit.id, count: info.availableCount }
  resetDialog.value = true
}

async function confirmReset() {
  const target = resetTarget.value
  if (!target || resetting.value !== undefined) return
  resetting.value = target.account.id
  try {
    const result = await api.resetCodexQuota(target.account.id, target.creditId)
    if (result.windowsReset > 0) ElMessage.success(`已重置 ${result.windowsReset} 个额度周期`)
    else ElMessage.info('上游未重置额度周期，请查看最新次数')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    resetDialog.value = false
    await loadQuota(target.account.id)
    resetting.value = undefined
  }
}

watch(search, () => { page.value = 1 })
watch([displayed, loading], ([rows, busy]) => {
  if (!busy) for (const row of rows) if (!quotas.value[row.id]) void loadQuota(row.id)
})
onMounted(load)
</script>

<template>
  <section class="workspace-page desktop-accounts" aria-labelledby="desktop-accounts-heading">
    <div class="page-heading"><div>
      <h1 id="desktop-accounts-heading">Codex 桌面账号</h1>
      <p>查看 ChatGPT 订阅额度，切换这台电脑上的 Codex 登录。</p>
    </div></div>
    <div class="panel desktop-toolbar">
      <el-input v-model="search" placeholder="搜索账号或套餐" aria-label="搜索账号" :prefix-icon="Search" clearable />
      <div class="page-actions">
        <el-button :icon="Refresh" :loading="loading" :disabled="!!switching" @click="load">刷新列表</el-button>
        <el-button type="primary" :icon="Plus" :disabled="!!switching || !!error" @click="startAuthorization()">添加账号</el-button>
      </div>
    </div>
    <el-alert v-if="error" :title="error" type="warning" :closable="false" class="page-error" />
    <div v-else-if="loading" v-loading="loading" class="panel desktop-empty" aria-label="正在加载账号" />
    <div v-else-if="!displayed.length" class="panel desktop-empty">
      <el-empty :description="search ? '没有匹配的账号' : '添加 ChatGPT 账号后可查看额度并切换'" :image-size="70" />
    </div>
    <template v-else>
      <div class="desktop-grid">
        <article v-for="row in displayed" :key="row.id" class="panel desktop-card" :class="{ 'last-applied': row.active }" :aria-label="row.name">
          <header class="desktop-card-head">
            <div class="identity">
              <h2>{{ row.name }}</h2>
              <div
                v-if="subscriptionExpiryInfo(quotas[row.id]?.data?.subscriptionExpiresAt)"
                class="sub-expiry"
                :class="subscriptionExpiryInfo(quotas[row.id]?.data?.subscriptionExpiresAt)?.tone"
              >
                {{ subscriptionExpiryInfo(quotas[row.id]?.data?.subscriptionExpiresAt)?.text }}
              </div>
            </div>
            <span v-if="row.active" class="pill applied">本机已应用</span>
            <span v-if="plan(row)" class="pill plan">{{ plan(row) }}</span>
          </header>
          <div class="quota" aria-label="订阅额度">
            <div v-for="window in quotas[row.id]?.data?.windows" :key="window.durationSeconds" class="quota-window">
              <div class="quota-head-row">
                <div class="quota-label">{{ windowLabel(window.durationSeconds) }}</div>
                <div
                  v-if="window.windowStats && (window.windowStats.requests > 0 || window.windowStats.tokens > 0 || window.windowStats.costMicro > 0)"
                  class="quota-stats-pills"
                >
                  <span class="qs-pill">{{ formatCompact(window.windowStats.requests) }} req</span>
                  <span class="qs-pill">{{ formatCompact(window.windowStats.tokens) }}</span>
                  <span class="qs-pill cost">${{ formatCostShort(window.windowStats.costMicro) }}</span>
                  <span
                    v-if="window.durationSeconds > 86400 && estimatedWindowCost(window.usedPercent, window.windowStats.costMicro)"
                    class="qs-pill est"
                    title="按当前周额度消耗比例推算的满额折算价值"
                  >
                    ≈ ${{ estimatedWindowCost(window.usedPercent, window.windowStats.costMicro) }}
                  </span>
                </div>
              </div>
              <div class="quota-meter" :class="remainingTone(window.usedPercent)">
                <div v-if="remaining(window.usedPercent) != null" class="quota-track" role="progressbar"
                  :aria-label="windowLabel(window.durationSeconds)" :aria-valuenow="remaining(window.usedPercent) ?? undefined">
                  <span :style="{ width: `${remaining(window.usedPercent)}%` }" />
                </div>
                <span>{{ remaining(window.usedPercent) == null ? '未知' : `${remaining(window.usedPercent)}%` }}</span>
              </div>
              <div class="dim quota-reset">{{ resetLabel(window.resetsAt) }}</div>
            </div>
            <p v-if="!quotas[row.id]?.data?.windows.length" class="dim quota-empty">{{ quotas[row.id]?.loading ? '正在读取额度…' : '暂无窗口额度' }}</p>
            <p v-if="quotas[row.id]?.error || credits(row.id)?.error" class="quota-warning" role="status">{{ quotas[row.id]?.error || credits(row.id)?.error }}</p>
            <p v-else-if="credits(row.id)?.availableCount && !credits(row.id)?.options.length" class="quota-warning">已查到次数，券明细暂未返回</p>
            <div class="quota-actions">
              <el-button link type="primary" :icon="Refresh" :loading="quotas[row.id]?.loading" :disabled="resetting === row.id" @click="loadQuota(row.id)">查询</el-button>
              <span class="quota-count" aria-live="polite">可用次数 {{ quotas[row.id]?.error ? '未知' : credits(row.id)?.availableCount ?? '未知' }}</span>
              <el-button link type="danger" :icon="Refresh" :loading="resetting === row.id"
                :disabled="resetting !== undefined || quotas[row.id]?.loading || !!quotas[row.id]?.error || !credits(row.id)?.availableCount || !credits(row.id)?.options.length"
                @click="openReset(row)">重置</el-button>
            </div>
          </div>
          <footer class="desktop-card-footer">
            <span class="dim">额度更新 {{ displayTime(quotas[row.id]?.data?.checkedAt) }}</span>
            <div class="page-actions">
              <el-button v-if="!row.desktopReady" size="small" @click="startAuthorization(row.id)">重新授权</el-button>
              <el-button v-else size="small" type="primary" :icon="Switch" :loading="switching === row.id" :disabled="!!switching" @click="switchAccount(row)">切换</el-button>
            </div>
          </footer>
        </article>
      </div>
      <el-pagination v-model:current-page="page" class="desktop-pages" layout="total, prev, pager, next" :page-size="pageSize" :total="filtered.length" />
    </template>
    <el-dialog v-model="authDialog" :title="reauthId ? '重新授权 Codex' : '添加 Codex 账号'" width="min(480px, 94vw)" destroy-on-close
      :close-on-click-modal="!authBusy" @closed="callback = ''; authorization = undefined">
      <div v-loading="authBusy" class="desktop-auth">
        <template v-if="authorization">
          <el-input :model-value="authorization.url" readonly aria-label="授权链接">
            <template #append><el-button @click="copyAuthorization">复制链接</el-button></template>
          </el-input>
          <p class="dim">在所选浏览器中打开链接。授权后，将地址栏中的 localhost:1455 回调地址粘贴到这里。</p>
          <el-input v-model="callback" type="textarea" :rows="3" placeholder="http://localhost:1455/auth/callback?..." aria-label="授权回调地址" />
        </template>
        <p v-else class="dim">生成链接后，可使用任意浏览器完成授权。</p>
      </div>
      <template #footer>
        <el-button :disabled="authBusy" @click="authDialog = false">取消</el-button>
        <el-button v-if="!authorization" type="primary" :loading="authBusy" @click="generateAuthorization">生成授权链接</el-button>
        <el-button v-else type="primary" :loading="authBusy" :disabled="!callback.trim()" @click="confirmAuthorization">保存账号</el-button>
      </template>
    </el-dialog>
    <el-dialog v-model="resetDialog" title="确认重置周限" width="min(480px, 94vw)" destroy-on-close
      :show-close="resetting === undefined" :close-on-click-modal="false" :close-on-press-escape="resetting === undefined">
      <p v-if="resetTarget">将为「{{ resetTarget.account.name }}」消耗 1 次重置次数。当前可用 {{ resetTarget.count }} 次。此操作不可撤销。</p>
      <template #footer>
        <el-button :disabled="resetting !== undefined" @click="resetDialog = false">取消</el-button>
        <el-button type="danger" :loading="resetting !== undefined" @click="confirmReset">确认重置</el-button>
      </template>
    </el-dialog>
  </section>
</template>

<style scoped>
.desktop-toolbar { display: flex; gap: 12px; flex-wrap: wrap; justify-content: space-between; padding: 12px 16px; margin-bottom: 16px; }
.desktop-toolbar .el-input { width: min(100%, 270px); }
.desktop-empty { min-height: 170px; }
.desktop-auth { min-height: 40px; }
.desktop-auth p { margin: 8px 0; }
.desktop-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 320px), 1fr)); gap: 14px; }
.desktop-card { display: flex; flex-direction: column; gap: 12px; padding: 14px; }
.desktop-card.last-applied { border-color: var(--el-color-primary); box-shadow: 0 2px 8px color-mix(in srgb, var(--el-color-primary) 16%, transparent); }
.desktop-card-head { display: flex; align-items: flex-start; gap: 6px; }
.identity { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.identity h2 { margin: 0; font-size: 14px; font-weight: 700; }
.sub-expiry { margin-top: 3px; font-size: 11px; color: var(--text-dim, #64748b); }
.sub-expiry.warn { color: #d97706; font-weight: 600; }
.sub-expiry.danger { color: #ef4444; font-weight: 600; }
.pill { display: inline-block; flex-shrink: 0; padding: 1px 7px; border-radius: 12px; font-size: 11px; font-weight: 700; white-space: nowrap; }
.plan { color: var(--el-color-primary); background: var(--el-color-primary-light-9); text-transform: uppercase; }
.applied { color: var(--ok); background: color-mix(in srgb, var(--ok) 13%, var(--panel)); }
.quota { flex: 1; padding: 10px 12px; background: var(--panel-2); border-radius: 8px; font-size: 12px; }
.quota-window + .quota-window { margin-top: 9px; }
.quota-head-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; margin-bottom: 3px; }
.quota-label { font-weight: 650; }
.quota-stats-pills { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
.qs-pill { padding: 1px 5px; border-radius: 4px; background: color-mix(in srgb, var(--border) 55%, var(--panel)); color: var(--text-dim, #64748b); font-size: 10px; font-variant-numeric: tabular-nums; line-height: 1.4; }
.qs-pill.cost { color: #059669; font-weight: 600; }
.qs-pill.est { color: #4f46e5; }
.quota-meter { display: flex; align-items: center; gap: 8px; color: #22c55e; font-weight: 700; font-variant-numeric: tabular-nums; }
.quota-meter.ok { color: #22c55e; }
.quota-meter.warn { color: #f59e0b; }
.quota-meter.danger { color: #ef4444; }
.quota-track { flex: 1; height: 5px; overflow: hidden; background: var(--border); border-radius: 8px; }
.quota-track span { display: block; height: 100%; border-radius: inherit; background: currentColor; transition: width 0.25s ease, background-color 0.25s ease; }
.quota-reset, .quota-empty, .quota-warning { font-size: 11px; }
.quota-warning { color: var(--warn); }
.quota-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
.quota-count { padding: 1px 6px; border: 1px solid var(--border); border-radius: 5px; }
.desktop-card-footer { display: flex; align-items: center; justify-content: space-between; gap: 6px 10px; flex-wrap: wrap; font-size: 11px; }
.desktop-pages { margin-top: 14px; }
</style>

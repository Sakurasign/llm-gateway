<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api, type Sub2AccountItem, type Sub2AccountStatsResponse } from '../../api/client'

const props = defineProps<{
  modelValue: boolean
  account: Sub2AccountItem | null
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
}>()

const visible = computed({
  get: () => props.modelValue,
  set: v => emit('update:modelValue', v)
})

const loading = ref(false)
const days = ref(30)
const metric = ref<'cost_micro' | 'requests' | 'tokens'>('cost_micro')
const stats = ref<Sub2AccountStatsResponse | null>(null)

watch(
  () => [props.modelValue, props.account?.id, days.value] as const,
  ([open]) => {
    if (!open || !props.account) return
    void loadStats()
  },
  { immediate: true }
)

async function loadStats() {
  if (!props.account) return
  loading.value = true
  try {
    stats.value = await api.getSub2AccountStats(props.account.id, days.value)
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

function fmtUsd(micro = 0) {
  return '$' + (micro / 1_000_000).toFixed(4)
}

function fmtNum(n = 0) {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + 'M'
  if (n >= 1_000) return (n / 1_000).toFixed(1) + 'K'
  return String(Math.round(n))
}

const trendPoints = computed(() => stats.value?.daily_trend || [])
const maxMetricVal = computed(() => {
  let max = 0
  for (const p of trendPoints.value) {
    const v = p[metric.value] || 0
    if (v > max) max = v
  }
  return max || 1
})

function barHeightPct(val: number) {
  if (val <= 0) return 3
  return Math.max(6, Math.round((val / maxMetricVal.value) * 100))
}

function formatMetricVal(val: number) {
  if (metric.value === 'cost_micro') return fmtUsd(val)
  return fmtNum(val)
}

const totalModelCost = computed(() => {
  const s = stats.value?.summary.cost_micro || 0
  return s > 0 ? s : 1
})
</script>

<template>
  <el-dialog
    v-model="visible"
    :title="`账号用量统计（近 ${days} 天）：${account?.name || ''}`"
    width="min(880px, 95vw)"
    destroy-on-close
  >
    <div v-if="account" class="as-root">
      <!-- Header Banner -->
      <div class="as-banner">
        <div>
          <div class="as-acct-title">{{ account.name }}</div>
          <div class="as-acct-sub">{{ account.email || account.identity }}</div>
        </div>
        <div class="as-banner-right">
          <el-segmented
            v-model="days"
            size="small"
            :options="[
              { label: '近 7 天', value: 7 },
              { label: '近 30 天', value: 30 },
              { label: '近 90 天', value: 90 }
            ]"
          />
          <el-tag :type="account.status === 'active' ? 'success' : 'info'" size="small">{{ account.status }}</el-tag>
        </div>
      </div>

      <div v-if="loading" class="as-loading">正在统计历史用量...</div>

      <template v-else-if="stats">
        <!-- Row 1: 4 Gradient KPI Cards -->
        <div class="as-kpi-grid">
          <div class="as-kpi kpi-emerald">
            <div class="as-kpi-label">累计费用</div>
            <div class="as-kpi-val mono">{{ fmtUsd(stats.summary.cost_micro) }}</div>
            <div class="as-kpi-sub">近 {{ days }} 天总消耗</div>
          </div>
          <div class="as-kpi kpi-blue">
            <div class="as-kpi-label">累计请求</div>
            <div class="as-kpi-val mono">{{ fmtNum(stats.summary.requests) }}</div>
            <div class="as-kpi-sub">总 Token {{ fmtNum(stats.summary.total_tokens) }}</div>
          </div>
          <div class="as-kpi kpi-amber">
            <div class="as-kpi-label">日均费用</div>
            <div class="as-kpi-val mono">{{ fmtUsd(stats.summary.avg_daily_cost_micro || 0) }}</div>
            <div class="as-kpi-sub">实际活跃 {{ stats.summary.actual_days_used || 0 }} 天</div>
          </div>
          <div class="as-kpi kpi-purple">
            <div class="as-kpi-label">日均请求</div>
            <div class="as-kpi-val mono">{{ fmtNum(stats.summary.avg_daily_requests || 0) }}</div>
            <div class="as-kpi-sub">活跃日平均调用</div>
          </div>
        </div>

        <!-- Row 2: Today / Peak Cost / Peak Requests -->
        <div class="as-sub-grid">
          <div class="as-sub-card">
            <span class="as-sub-title">今日概览</span>
            <div class="as-sub-main mono">
              {{ fmtUsd(stats.summary.today_cost_micro || 0) }} · {{ fmtNum(stats.summary.today_requests || 0) }} 次
            </div>
            <span class="as-sub-foot">Token {{ fmtNum(stats.summary.today_tokens || 0) }}</span>
          </div>
          <div class="as-sub-card">
            <span class="as-sub-title">费用峰值日</span>
            <div class="as-sub-main mono">{{ fmtUsd(stats.summary.peak_cost_day?.cost_micro || 0) }}</div>
            <span class="as-sub-foot">{{ stats.summary.peak_cost_day?.date || '-' }}</span>
          </div>
          <div class="as-sub-card">
            <span class="as-sub-title">请求峰值日</span>
            <div class="as-sub-main mono">{{ fmtNum(stats.summary.peak_requests_day?.requests || 0) }} 次</div>
            <span class="as-sub-foot">{{ stats.summary.peak_requests_day?.date || '-' }}</span>
          </div>
        </div>

        <!-- Daily Trend Chart -->
        <div class="as-chart-box">
          <div class="as-chart-head">
            <span class="as-section-title">每日趋势图</span>
            <el-segmented
              v-model="metric"
              size="small"
              :options="[
                { label: '费用', value: 'cost_micro' },
                { label: '请求数', value: 'requests' },
                { label: 'Token', value: 'tokens' }
              ]"
            />
          </div>
          <div class="as-bars">
            <el-tooltip
              v-for="pt in trendPoints"
              :key="pt.date"
              placement="top"
              :content="`${pt.date}｜费用 ${fmtUsd(pt.cost_micro)}｜请求 ${pt.requests}｜Token ${fmtNum(pt.tokens)}`"
            >
              <div class="as-bar-col">
                <div class="as-bar-track">
                  <div
                    class="as-bar-fill"
                    :class="{ empty: (pt[metric] || 0) === 0 }"
                    :style="{ height: barHeightPct(pt[metric] || 0) + '%' }"
                  />
                </div>
                <span class="as-bar-label">{{ pt.date.slice(5) }}</span>
              </div>
            </el-tooltip>
          </div>
          <div class="as-chart-foot">
            <span>区间峰值：{{ formatMetricVal(maxMetricVal) }}</span>
            <span>共 {{ trendPoints.length }} 天</span>
          </div>
        </div>

        <!-- Model Distribution Table -->
        <div class="as-models-box">
          <div class="as-section-title" style="margin-bottom: 8px">模型分布明细</div>
          <el-table :data="stats.models || []" size="small" max-height="240" empty-text="近周期内暂无调用记录">
            <el-table-column prop="model" label="模型" min-width="180">
              <template #default="{ row }"><span class="mono">{{ row.model }}</span></template>
            </el-table-column>
            <el-table-column prop="requests" label="请求数" width="90" align="right" />
            <el-table-column label="Token" width="120" align="right">
              <template #default="{ row }"><span class="mono">{{ fmtNum(row.total_tokens) }}</span></template>
            </el-table-column>
            <el-table-column label="平均耗时" width="95" align="right">
              <template #default="{ row }">
                <span class="mono">{{ row.avg_duration_ms ? `${row.avg_duration_ms}ms` : '-' }}</span>
              </template>
            </el-table-column>
            <el-table-column label="费用 / 占比" min-width="160">
              <template #default="{ row }">
                <div class="as-cost-bar">
                  <span class="mono">{{ fmtUsd(row.cost_micro) }}</span>
                  <el-progress
                    :percentage="Math.min(100, Math.round((row.cost_micro / totalModelCost) * 100))"
                    :show-text="false"
                    :stroke-width="6"
                    style="flex: 1"
                  />
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </template>
    </div>
  </el-dialog>
</template>

<style scoped>
.as-root {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.as-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-radius: 12px;
  background: var(--sakura-primary-soft, #eef2ff);
  border: 1px solid rgba(99, 102, 241, 0.22);
}

.as-acct-title {
  font-weight: 700;
  font-size: 14.5px;
  color: var(--sakura-text);
}

.as-acct-sub {
  font-size: 12px;
  color: var(--sakura-muted);
  margin-top: 2px;
}

.as-banner-right {
  display: flex;
  align-items: center;
  gap: 10px;
}

.as-loading {
  text-align: center;
  padding: 40px;
  color: var(--sakura-muted);
}

.as-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.as-kpi {
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface);
}

.as-kpi.kpi-emerald { border-left: 3px solid #10b981; }
.as-kpi.kpi-blue { border-left: 3px solid #3b82f6; }
.as-kpi.kpi-amber { border-left: 3px solid #f59e0b; }
.as-kpi.kpi-purple { border-left: 3px solid #8b5cf6; }

.as-kpi-label {
  font-size: 12px;
  color: var(--sakura-muted);
}

.as-kpi-val {
  font-size: 20px;
  font-weight: 700;
  color: var(--sakura-text);
  margin-top: 4px;
}

.as-kpi-sub {
  font-size: 11.5px;
  color: var(--sakura-muted);
  margin-top: 2px;
}

.as-sub-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.as-sub-card {
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface-muted);
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.as-sub-title {
  font-size: 11.5px;
  color: var(--sakura-muted);
}

.as-sub-main {
  font-size: 14px;
  font-weight: 700;
  color: var(--sakura-text);
}

.as-sub-foot {
  font-size: 11.5px;
  color: var(--sakura-muted);
}

.as-chart-box {
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface);
}

.as-chart-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}

.as-section-title {
  font-weight: 600;
  font-size: 13px;
  color: var(--sakura-text);
}

.as-bars {
  display: flex;
  align-items: flex-end;
  gap: 3px;
  height: 150px;
  padding-top: 8px;
}

.as-bar-col {
  flex: 1;
  min-width: 0;
  height: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
}

.as-bar-track {
  flex: 1;
  width: 100%;
  display: flex;
  align-items: flex-end;
  justify-content: center;
}

.as-bar-fill {
  width: 78%;
  max-width: 18px;
  border-radius: 4px 4px 0 0;
  background: linear-gradient(180deg, #6366f1 0%, #818cf8 100%);
  transition: height 0.25s ease;
}

.as-bar-fill.empty {
  background: var(--sakura-border);
  opacity: 0.45;
}

.as-bar-label {
  font-size: 9.5px;
  color: var(--sakura-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: clip;
}

.as-bars :nth-child(even) .as-bar-label {
  opacity: 0.55;
}

.as-chart-foot {
  margin-top: 8px;
  display: flex;
  justify-content: space-between;
  font-size: 11.5px;
  color: var(--sakura-muted);
}

.as-models-box {
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface);
}

.as-cost-bar {
  display: flex;
  align-items: center;
  gap: 8px;
}

.mono {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

@media (max-width: 720px) {
  .as-kpi-grid {
    grid-template-columns: repeat(2, 1fr);
  }
  .as-sub-grid {
    grid-template-columns: 1fr;
  }
}
</style>

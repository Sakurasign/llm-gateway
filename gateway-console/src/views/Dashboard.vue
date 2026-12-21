<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount, nextTick, watch } from 'vue'
import * as echarts from 'echarts'
import { Calendar, CircleCheck, Coin, DataAnalysis, Refresh, Timer } from '@element-plus/icons-vue'
import { api } from '../api/client'
import { useTheme } from '../composables/useTheme'
import type { StatsOverview, ModelStat, ChannelStat, TimeseriesPoint } from '../api/types'

const stats = ref<StatsOverview>({
  requests: 0,
  errors: 0,
  input_tokens: 0,
  output_tokens: 0,
  cost_micro: 0,
  avg_ms: 0,
  successRate: 1
})
const byModel = ref<ModelStat[]>([])
const byChannel = ref<ChannelStat[]>([])
const loading = ref(true)
const err = ref('')

const { isDark } = useTheme()

const chartEl = ref<HTMLDivElement | null>(null)
let chart: echarts.ECharts | null = null
let timer: number | null = null
let lastSeries: TimeseriesPoint[] = []

function fmtCost(micro: number): string {
  return '$' + (micro / 1_000_000).toFixed(6)
}

function fmtDuration(ms: number | null | undefined): string {
  return ms == null ? '—' : `${ms.toFixed(0)} ms`
}

function fmtNum(n: number | undefined): string {
  return Number(n ?? 0).toLocaleString()
}

async function load(): Promise<void> {
  loading.value = true
  err.value = ''
  try {
    const [s, m, c, ts] = await Promise.all([
      api.statsOverview(),
      api.statsByModel(),
      api.statsByChannel(),
      api.timeseries()
    ])
    stats.value = s
    byModel.value = m.data ?? []
    byChannel.value = c.data ?? []
    lastSeries = ts.data ?? []
    await nextTick()
    renderChart()
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function renderChart(): void {
  if (!chartEl.value) return
  if (!chart) {
    chart = echarts.init(chartEl.value)
  }

  const axisColor = isDark.value ? '#94a3b8' : '#64748b'
  const splitColor = isDark.value ? 'rgba(148, 163, 184, 0.12)' : '#edf1f7'
  const primaryColor = isDark.value ? '#818cf8' : '#4f46e5'
  const emeraldColor = isDark.value ? '#34d399' : '#10b981'

  chart.setOption(
    {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        backgroundColor: isDark.value ? '#162033' : '#ffffff',
        borderColor: isDark.value ? 'rgba(148,163,184,0.2)' : '#e5eaf2',
        textStyle: { color: isDark.value ? '#f1f5f9' : '#0f172a', fontSize: 12 }
      },
      legend: { data: ['请求数', 'Token'], textStyle: { color: axisColor, fontSize: 12 }, top: 4, icon: 'roundRect' },
      grid: { left: 48, right: 52, top: 42, bottom: 28 },
      xAxis: {
        type: 'category',
        data: lastSeries.map((r) => r.ts),
        axisLabel: { color: axisColor, fontSize: 11 },
        axisLine: { lineStyle: { color: splitColor } },
        axisTick: { show: false }
      },
      yAxis: [
        {
          type: 'value',
          axisLabel: { color: axisColor, fontSize: 11 },
          splitLine: { lineStyle: { color: splitColor, type: 'dashed' } }
        },
        {
          type: 'value',
          axisLabel: { color: axisColor, fontSize: 11 },
          splitLine: { show: false }
        }
      ],
      series: [
        {
          name: '请求数',
          type: 'line',
          smooth: true,
          symbolSize: 6,
          lineStyle: { width: 2.5, color: primaryColor },
          data: lastSeries.map((r) => r.requests),
          itemStyle: { color: primaryColor },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: isDark.value ? 'rgba(129, 140, 248, 0.28)' : 'rgba(79, 70, 229, 0.20)' },
              { offset: 1, color: isDark.value ? 'rgba(129, 140, 248, 0.01)' : 'rgba(79, 70, 229, 0.01)' }
            ])
          }
        },
        {
          name: 'Token',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          symbolSize: 6,
          lineStyle: { width: 2.2, color: emeraldColor },
          data: lastSeries.map((r) => r.tokens),
          itemStyle: { color: emeraldColor }
        }
      ]
    },
    true
  )
}

// 主题切换时重绘（ECharts 不会自动跟随 CSS 变量）
watch(isDark, () => {
  renderChart()
})

function onResize(): void {
  chart?.resize()
}

onMounted(() => {
  void load()
  timer = window.setInterval(() => void load(), 15000)
  window.addEventListener('resize', onResize)
})

onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
  window.removeEventListener('resize', onResize)
  chart?.dispose()
  chart = null
})
</script>

<template>
  <section class="workspace-page admin-dashboard">
  <div class="page-heading">
    <div><h1>管理概览</h1><p>近 24 小时网关运行数据</p></div>
    <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
  </div>

  <el-alert v-if="err" :title="err" type="error" :closable="false" style="margin-bottom: 14px" />

  <div class="console-metrics" v-loading="loading">
    <div class="console-metric"><span class="metric-icon blue"><el-icon><DataAnalysis /></el-icon></span><div>请求总数<strong>{{ fmtNum(stats.requests) }}</strong></div></div>
    <div class="console-metric"><span class="metric-icon teal"><el-icon><CircleCheck /></el-icon></span><div>成功率<strong>{{ (stats.successRate * 100).toFixed(1) }}%</strong></div></div>
    <div class="console-metric"><span class="metric-icon violet"><el-icon><Calendar /></el-icon></span><div>输入 / 输出 Token<strong>{{ fmtNum(stats.input_tokens) }} / {{ fmtNum(stats.output_tokens) }}</strong></div></div>
    <div class="console-metric"><span class="metric-icon amber"><el-icon><Coin /></el-icon></span><div>累计成本<strong>{{ fmtCost(stats.cost_micro) }}</strong></div></div>
    <div class="console-metric"><span class="metric-icon blue"><el-icon><Timer /></el-icon></span><div>平均耗时<strong>{{ fmtDuration(stats.avg_ms) }}</strong></div></div>
  </div>

  <section class="console-card">
    <div class="console-card-head"><h2>请求趋势</h2><router-link to="/logs">使用记录</router-link></div>
    <div ref="chartEl" class="admin-trend"></div>
  </section>

  <div class="admin-dashboard-grid">
    <section class="console-card">
      <div class="console-card-head"><h2>按模型</h2><router-link to="/models">模型映射</router-link></div>
      <el-table :data="byModel" size="small" stripe>
        <el-table-column prop="virtual_model" label="模型" min-width="150">
          <template #default="{ row }">
            <span class="mono">{{ row.virtual_model }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="requests" label="请求" width="90" />
        <el-table-column label="Token" width="120">
          <template #default="{ row }">
            {{ fmtNum(Number(row.input_tokens) + Number(row.output_tokens)) }}
          </template>
        </el-table-column>
        <el-table-column label="成本" width="130">
          <template #default="{ row }">
            <span class="mono">{{ fmtCost(row.cost_micro) }}</span>
          </template>
        </el-table-column>
        <template #empty><span class="dim">暂无数据</span></template>
      </el-table>
    </section>
    <section class="console-card">
      <div class="console-card-head"><h2>按渠道</h2><router-link to="/channels">渠道管理</router-link></div>
      <el-table :data="byChannel" size="small" stripe>
        <el-table-column prop="channel_name" label="渠道" min-width="140">
          <template #default="{ row }">
            <span class="mono">{{ row.channel_name }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="requests" label="请求" width="90" />
        <el-table-column prop="errors" label="错误" width="80" />
        <el-table-column label="平均耗时" width="110">
          <template #default="{ row }">{{ fmtDuration(row.avg_ms) }}</template>
        </el-table-column>
        <template #empty><span class="dim">暂无数据</span></template>
      </el-table>
    </section>
  </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Refresh, Search } from '@element-plus/icons-vue'
import { api, type ModelPrice } from '../api/client'
import { displayModelName } from '../api/display'

const rows = ref<ModelPrice[]>([])
const search = ref('')
const missingOnly = ref(false)
const loading = ref(false)
const error = ref('')
const visible = computed(() => rows.value.filter(row => (!missingOnly.value || row.source === 'MISSING') &&
  [row.model, row.upstream, displayModelName(row.upstream, row.protocol), row.protocol].some(text => text.toLowerCase().includes(search.value.toLowerCase().trim()))))
const missing = computed(() => rows.value.filter(row => row.source === 'MISSING').length)
const format = (rate: number) => `$${rate.toLocaleString('en-US', { maximumFractionDigits: 10 })}`

async function load() {
  loading.value = true
  error.value = ''
  try { rows.value = (await api.prices()).data }
  catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}

onMounted(load)
</script>

<template>
  <section class="workspace-page">
    <div class="page-heading"><div><h1>模型定价</h1><p>按上游模型的官方标准价计费，单位为 USD / 百万 Token。</p></div><el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button></div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />
    <section class="console-card">
      <div class="console-toolbar">
        <el-input v-model="search" :prefix-icon="Search" placeholder="搜索模型或协议" aria-label="搜索模型" clearable />
        <el-checkbox v-model="missingOnly">仅显示缺少定价（{{ missing }}）</el-checkbox>
      </div>
      <el-table :data="visible" v-loading="loading" empty-text="没有匹配的模型">
        <el-table-column prop="model" label="客户端模型" min-width="135" />
        <el-table-column label="上游模型" min-width="147"><template #default="{ row }">
          <span :title="row.upstream">{{ displayModelName(row.upstream, row.protocol) }}</span>
        </template></el-table-column>
        <el-table-column label="定价来源" min-width="104"><template #default="{ row }">
          <a v-if="row.sourceUrl" :href="row.sourceUrl" target="_blank" rel="noopener noreferrer">官方定价</a>
          <el-tag v-else-if="row.source === 'FREE'" type="success">免费（不计价）</el-tag>
          <el-tag v-else type="warning">待定价</el-tag>
        </template></el-table-column>
        <el-table-column label="输入 / 输出（USD）" min-width="150"><template #default="{ row }"><div v-for="tier in row.tiers" :key="tier.inputTokensLte ?? 'default'">{{ format(tier.inputPerMillion) }} / {{ format(tier.outputPerMillion) }}<small v-if="tier.inputTokensLte" class="dim"> ≤ {{ tier.inputTokensLte.toLocaleString() }}</small></div><span v-if="!row.tiers.length" class="dim">—</span></template></el-table-column>
        <el-table-column label="缓存读取 / 写入" min-width="134"><template #default="{ row }"><div v-for="tier in row.tiers" :key="tier.inputTokensLte ?? 'default'">{{ format(tier.cacheReadPerMillion) }} / {{ format(tier.cacheWritePerMillion) }}</div><span v-if="!row.tiers.length" class="dim">—</span></template></el-table-column>
      </el-table>
    </section>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Refresh } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { api, type PendingReconciliation } from '../api/client'

const rows = ref<PendingReconciliation[]>([])
const offset = ref(0)
const loading = ref(false)
const error = ref('')
const dialog = ref(false)
const selected = ref<PendingReconciliation>()
const saving = ref(false)
const action = ref<'settle' | 'refund' | 'releaseLegacy'>('settle')
const legacy = computed(() => selected.value?.reason.startsWith('legacy_reservation_') === true)
const amount = ref('')
const evidence = ref('')
const reasons: Record<string, string> = {
  reservation_expired: '预扣等待超时', stream_missing_final_usage: '缺少最终流式用量',
  stream_interrupted: '流式连接中断', invalid_stream: '上游返回了非流式响应',
  upstream_http_error: '上游返回错误', upstream_read_error: '上游响应截断或无法读取',
  upstream_transport_error: '上游连接异常', missing_final_usage: '缺少最终用量',
  invalid_gemini_response: 'Gemini 响应无法转换', settlement_failed: '入账失败', pricing_error: '用量无法计价',
  legacy_reservation_pending: '旧版未结清预扣', legacy_reservation_expired: '旧版过期预扣'
}

const dollars = (micros: number) => `$${(micros / 1_000_000).toLocaleString('en-US', { maximumFractionDigits: 6 })}`

async function load(next = offset.value) {
  loading.value = true
  error.value = ''
  try {
    const result = await api.pendingReconciliation(next)
    rows.value = result.data
    offset.value = next
  } catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}

function edit(row: PendingReconciliation) {
  selected.value = row
  action.value = row.reason.startsWith('legacy_reservation_') ? 'releaseLegacy' : 'settle'
  amount.value = ''
  evidence.value = ''
  dialog.value = true
}

async function submit() {
  if (!selected.value || saving.value) return
  if (!evidence.value.trim() || new TextEncoder().encode(evidence.value.trim()).length > 512) {
    ElMessage.warning('请填写上游账单编号或核对依据，最多 512 字节。')
    return
  }
  let micros: number | undefined
  if (action.value === 'settle') {
    const match = /^(\d+)(?:\.(\d{1,6}))?$/.exec(amount.value.trim())
    if (!match) { ElMessage.warning('请输入非负美元金额，最多六位小数。'); return }
    micros = Number(match[1]) * 1_000_000 + Number((match[2] ?? '').padEnd(6, '0'))
    if (!Number.isSafeInteger(micros)) { ElMessage.warning('金额超出可输入范围。'); return }
  }
  saving.value = true
  try {
    const result = await api.reconcile(selected.value.request_id, { action: action.value === 'settle' ? 'settle' : 'refund', evidence: evidence.value.trim(), cost_micro: micros,
      legacy_posting: legacy.value ? (action.value === 'releaseLegacy' ? 'posted' : action.value === 'settle' ? 'unposted' : 'uncharged') : undefined })
    dialog.value = false
    ElMessage.success(result.applied ? '已结清' : '该请求此前已按同一结果结清')
    await load(rows.value.length === 1 && offset.value > 0 ? offset.value - 100 : offset.value)
  } catch (e) { ElMessage.error((e as Error).message) }
  finally { saving.value = false }
}

onMounted(() => load())
</script>

<template>
  <section class="workspace-page">
    <div class="page-heading">
      <div><h1>账务对账</h1><p>核对上游账单后，按实际费用结算，或确认未计费后退回预扣。</p></div>
      <el-button :icon="Refresh" :loading="loading" @click="load()">刷新</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />
    <section class="console-card">
      <el-table :data="rows" v-loading="loading" empty-text="没有待对账记录">
        <el-table-column label="请求" min-width="190" show-overflow-tooltip>
          <template #default="{ row }"><div>{{ row.request_id }}</div><small class="dim">{{ row.upstream_request_id || '无上游请求 ID' }}</small></template>
        </el-table-column>
        <el-table-column label="来源" min-width="145" show-overflow-tooltip>
          <template #default="{ row }"><div>{{ row.upstream_model || '—' }}</div><small class="dim">用户 {{ row.user_id }} · 渠道 {{ row.channel_id ?? '—' }}</small></template>
        </el-table-column>
        <el-table-column label="待核对原因" min-width="145">
          <template #default="{ row }">{{ reasons[row.reason] || row.reason || '待人工确认' }}</template>
        </el-table-column>
        <el-table-column label="预扣" width="105"><template #default="{ row }">{{ dollars(row.reserved_micro) }}</template></el-table-column>
        <el-table-column label="记录时间" width="165"><template #default="{ row }">{{ new Date(row.created_at).toLocaleString() }}</template></el-table-column>
        <el-table-column label="操作" width="82"><template #default="{ row }"><el-button type="primary" link @click="edit(row)">处理</el-button></template></el-table-column>
      </el-table>
      <div v-if="offset || rows.length === 100" class="console-toolbar">
        <el-button :disabled="loading || !offset" @click="load(offset - 100)">上一页</el-button>
        <el-button :disabled="loading || rows.length < 100" @click="load(offset + 100)">下一页</el-button>
      </div>
    </section>
    <el-dialog v-model="dialog" title="结清请求" width="min(460px, 92vw)" :close-on-click-modal="false">
      <p class="dim">{{ selected?.request_id }}</p>
      <p v-if="selected?.observed_cost_micro != null">根据已收到的用量计算的费用为 {{ dollars(selected.observed_cost_micro) }}。请以上游账单为准。</p>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="处理方式"><el-radio-group v-model="action">
          <el-radio v-if="legacy" value="releaseLegacy">旧账已入账，释放预扣</el-radio>
          <el-radio value="settle">{{ legacy ? '旧账未入账，按实际费用结算' : '按实际费用结算' }}</el-radio>
          <el-radio value="refund">确认未计费并退款</el-radio>
        </el-radio-group></el-form-item>
        <el-form-item v-if="action === 'settle'" label="实际费用（USD）"><el-input v-model="amount" inputmode="decimal" aria-label="实际费用（USD）" /></el-form-item>
        <el-form-item label="核对依据"><el-input v-model="evidence" type="textarea" :rows="2" aria-label="核对依据" /></el-form-item>
      </el-form>
      <template #footer><el-button :disabled="saving" @click="dialog = false">取消</el-button><el-button type="primary" :loading="saving" @click="submit">确认结清</el-button></template>
    </el-dialog>
  </section>
</template>

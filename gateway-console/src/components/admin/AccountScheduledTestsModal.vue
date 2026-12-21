<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CaretRight, Delete, Plus, Refresh } from '@element-plus/icons-vue'
import {
  api,
  type Sub2AccountItem,
  type Sub2ScheduledTestPlan,
  type Sub2ScheduledTestResult
} from '../../api/client'

const props = defineProps<{
  modelValue: boolean
  account: Sub2AccountItem | null
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
  (e: 'changed'): void
}>()

const visible = computed({
  get: () => props.modelValue,
  set: v => emit('update:modelValue', v)
})

const loading = ref(false)
const saving = ref(false)
const showAddForm = ref(false)
const plans = ref<Sub2ScheduledTestPlan[]>([])
const expandedPlanId = ref<number | null>(null)
const resultsMap = reactive<Record<number, Sub2ScheduledTestResult[]>>({})
const loadingResultsId = ref<number | null>(null)
const runningPlanId = ref<number | null>(null)

const cronPresets = [
  { label: '每 30 分钟', value: '*/30 * * * *' },
  { label: '每小时', value: '0 * * * *' },
  { label: '每 6 小时', value: '0 */6 * * *' },
  { label: '每天 00:00', value: '0 0 * * *' }
]

const newPlan = reactive({
  model_id: 'gpt-5.4',
  cron_expression: '*/30 * * * *',
  max_results: 50,
  enabled: true,
  auto_recover: true
})

const modelSuggestions = computed(() => {
  const acc = props.account
  if (!acc) return ['gpt-5.4', 'gpt-5.3-codex', 'gpt-5-mini', 'gpt-4o-mini']
  const list = new Set<string>()
  for (const m of acc.selected_models || []) list.add(m)
  for (const m of acc.discovered_models || []) if (m.id) list.add(m.id)
  if (list.size === 0) {
    if (acc.platform === 'workbuddy') {
      ;['workbuddy-auto', 'deepseek-v4.1-flash', 'glm-5.3', 'hy4flash'].forEach(m => list.add(m))
    } else {
      ;['gpt-5.4', 'gpt-5.4-mini', 'gpt-5.3-codex', 'gpt-5-codex', 'gpt-4o-mini'].forEach(m => list.add(m))
    }
  }
  return Array.from(list)
})

watch(
  () => [props.modelValue, props.account?.id] as const,
  ([open]) => {
    if (!open || !props.account) return
    showAddForm.value = false
    expandedPlanId.value = null
    newPlan.model_id = modelSuggestions.value[0] || 'gpt-5.4'
    void loadPlans()
  },
  { immediate: true }
)

async function loadPlans() {
  if (!props.account) return
  loading.value = true
  try {
    const res = await api.listAccountScheduledTests(props.account.id)
    plans.value = res.items || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loading.value = false
  }
}

async function handleCreatePlan() {
  if (!props.account || saving.value) return
  saving.value = true
  try {
    await api.createAccountScheduledTest(props.account.id, {
      model_id: newPlan.model_id.trim() || 'gpt-5.4',
      cron_expression: newPlan.cron_expression.trim() || '*/30 * * * *',
      max_results: newPlan.max_results,
      enabled: newPlan.enabled,
      auto_recover: newPlan.auto_recover
    })
    ElMessage.success('已添加定时巡检计划')
    showAddForm.value = false
    await loadPlans()
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function handleTogglePlan(plan: Sub2ScheduledTestPlan, enabled: boolean) {
  try {
    const updated = await api.updateAccountScheduledTest(plan.id, { enabled })
    Object.assign(plan, updated)
    ElMessage.success(enabled ? '已启用定时巡检' : '已暂停定时巡检')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function handleRunNow(plan: Sub2ScheduledTestPlan) {
  runningPlanId.value = plan.id
  try {
    const res = await api.runAccountScheduledTest(plan.id)
    if (res.status === 'passed') {
      ElMessage.success(`巡检通过（${res.latency_ms}ms）${res.recovered ? '，并已自动恢复账号状态' : ''}`)
    } else {
      ElMessage.warning(`巡检失败：${res.message}`)
    }
    await loadPlans()
    expandedPlanId.value = plan.id
    await loadResults(plan.id)
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    runningPlanId.value = null
  }
}

async function handleDeletePlan(plan: Sub2ScheduledTestPlan) {
  try {
    await ElMessageBox.confirm(`确定删除模型 ${plan.model_id} 的定时巡检计划？`, '删除计划', { type: 'warning' })
  } catch {
    return
  }
  try {
    await api.deleteAccountScheduledTest(plan.id)
    ElMessage.success('巡检计划已删除')
    await loadPlans()
    emit('changed')
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function toggleExpand(planId: number) {
  if (expandedPlanId.value === planId) {
    expandedPlanId.value = null
    return
  }
  expandedPlanId.value = planId
  await loadResults(planId)
}

async function loadResults(planId: number) {
  loadingResultsId.value = planId
  try {
    const res = await api.listAccountScheduledTestResults(planId, 30)
    resultsMap[planId] = res.items || []
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    loadingResultsId.value = null
  }
}

function formatTime(iso?: string | null) {
  if (!iso) return '尚未执行'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('zh-CN')
}
</script>

<template>
  <el-dialog
    v-model="visible"
    :title="`定时巡检计划：${account?.name || ''}`"
    width="min(760px, 95vw)"
    destroy-on-close
  >
    <div class="st-root">
      <div class="st-header">
        <span class="st-subtitle">按 Cron 表达式定时自动探测账号连通性，可选在探测恢复后自动解除异常/冷却状态。</span>
        <el-button type="primary" size="small" :icon="Plus" @click="showAddForm = !showAddForm">
          {{ showAddForm ? '收起表单' : '添加巡检计划' }}
        </el-button>
      </div>

      <!-- Add Plan Form -->
      <div v-if="showAddForm" class="st-add-card">
        <el-form label-position="top" size="small">
          <div class="st-grid-2">
            <el-form-item label="测试模型">
              <el-select v-model="newPlan.model_id" filterable allow-create default-first-option style="width: 100%">
                <el-option v-for="m in modelSuggestions" :key="m" :label="m" :value="m" />
              </el-select>
            </el-form-item>
            <el-form-item label="Cron 表达式（分 时 日 月 周）">
              <el-input v-model="newPlan.cron_expression" placeholder="*/30 * * * *" />
              <div class="st-presets">
                <button
                  v-for="p in cronPresets"
                  :key="p.value"
                  type="button"
                  class="st-preset-chip"
                  @click="newPlan.cron_expression = p.value"
                >
                  {{ p.label }}
                </button>
              </div>
            </el-form-item>
          </div>
          <div class="st-grid-3">
            <el-form-item label="保留历史条数">
              <el-input-number v-model="newPlan.max_results" :min="5" :max="500" style="width: 100%" />
            </el-form-item>
            <el-form-item label="立即启用">
              <el-switch v-model="newPlan.enabled" />
            </el-form-item>
            <el-form-item label="测试通过后自动恢复异常状态">
              <el-switch v-model="newPlan.auto_recover" />
            </el-form-item>
          </div>
        </el-form>
        <div class="st-add-actions">
          <el-button size="small" @click="showAddForm = false">取消</el-button>
          <el-button type="primary" size="small" :loading="saving" @click="handleCreatePlan">保存计划</el-button>
        </div>
      </div>

      <!-- Plans List -->
      <div v-if="loading" class="st-empty">正在加载定时巡检计划...</div>
      <div v-else-if="plans.length === 0" class="st-empty">
        暂无定时巡检计划，点击右上角「添加巡检计划」创建。
      </div>
      <div v-else class="st-plans">
        <div v-for="plan in plans" :key="plan.id" class="st-plan-card">
          <div class="st-plan-row" @click="toggleExpand(plan.id)">
            <div class="st-plan-main">
              <div class="st-plan-top">
                <span class="st-model mono">{{ plan.model_id }}</span>
                <el-tag size="small" effect="plain" class="mono">{{ plan.cron_expression }}</el-tag>
                <el-tag v-if="plan.auto_recover" size="small" type="success" effect="light">自动恢复</el-tag>
                <el-tag
                  v-if="plan.last_status"
                  size="small"
                  :type="plan.last_status === 'passed' ? 'success' : 'danger'"
                >
                  {{ plan.last_status === 'passed' ? `通过 ${plan.last_latency_ms}ms` : '失败' }}
                </el-tag>
              </div>
              <div class="st-plan-meta">
                <span>上次运行：{{ formatTime(plan.last_run_at) }}</span>
                <span v-if="plan.last_message" class="st-last-msg">{{ plan.last_message }}</span>
              </div>
            </div>
            <div class="st-plan-ops" @click.stop>
              <el-switch :model-value="plan.enabled" size="small" @change="(v: any) => handleTogglePlan(plan, Boolean(v))" />
              <el-button
                size="small"
                link
                type="primary"
                :icon="CaretRight"
                :loading="runningPlanId === plan.id"
                @click="handleRunNow(plan)"
              >
                立即执行
              </el-button>
              <el-button size="small" link type="danger" :icon="Delete" @click="handleDeletePlan(plan)">
                删除
              </el-button>
            </div>
          </div>

          <!-- Expanded History -->
          <div v-if="expandedPlanId === plan.id" class="st-history">
            <div class="st-history-head">
              <span>近期执行记录</span>
              <el-button size="small" link :icon="Refresh" :loading="loadingResultsId === plan.id" @click="loadResults(plan.id)">
                刷新
              </el-button>
            </div>
            <el-table :data="resultsMap[plan.id] || []" size="small" max-height="220" empty-text="暂无执行记录">
              <el-table-column label="时间" width="165">
                <template #default="{ row }">{{ formatTime(row.started_at) }}</template>
              </el-table-column>
              <el-table-column label="结果" width="90">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.status === 'passed' ? 'success' : 'danger'">
                    {{ row.status === 'passed' ? '通过' : '失败' }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="延迟" width="85">
                <template #default="{ row }"><span class="mono">{{ row.latency_ms }}ms</span></template>
              </el-table-column>
              <el-table-column label="详情" min-width="200">
                <template #default="{ row }">
                  <span>{{ row.message }}</span>
                  <el-tag v-if="row.recovered" size="small" type="success" style="margin-left: 6px">已自动恢复</el-tag>
                </template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </div>
    </div>
  </el-dialog>
</template>

<style scoped>
.st-root {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.st-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.st-subtitle {
  font-size: 12.5px;
  color: var(--sakura-muted);
}

.st-add-card {
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid rgba(99, 102, 241, 0.28);
  background: var(--sakura-primary-soft, #eef2ff);
}

.st-grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.st-grid-3 {
  display: grid;
  grid-template-columns: 1fr 1fr 1.4fr;
  gap: 12px;
}

.st-presets {
  display: flex;
  gap: 6px;
  margin-top: 6px;
  flex-wrap: wrap;
}

.st-preset-chip {
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface);
  color: var(--sakura-muted);
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 11px;
  cursor: pointer;
}

.st-preset-chip:hover {
  border-color: var(--sakura-primary);
  color: var(--sakura-primary);
}

.st-add-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.st-empty {
  padding: 36px 20px;
  text-align: center;
  color: var(--sakura-muted);
  border: 1px dashed var(--sakura-border);
  border-radius: 12px;
  font-size: 13px;
}

.st-plans {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.st-plan-card {
  border: 1px solid var(--sakura-border);
  border-radius: 12px;
  background: var(--sakura-surface);
  overflow: hidden;
}

.st-plan-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 14px;
  cursor: pointer;
}

.st-plan-row:hover {
  background: var(--sakura-surface-muted);
}

.st-plan-main {
  min-width: 0;
  flex: 1;
}

.st-plan-top {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.st-model {
  font-weight: 700;
  font-size: 13.5px;
  color: var(--sakura-text);
}

.st-plan-meta {
  margin-top: 5px;
  font-size: 12px;
  color: var(--sakura-muted);
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}

.st-last-msg {
  color: var(--sakura-text-soft);
}

.st-plan-ops {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.st-plan-ops :deep(.el-button + .el-button) {
  margin-left: 0;
}

.st-history {
  border-top: 1px solid var(--sakura-border);
  padding: 10px 14px 12px;
  background: var(--sakura-surface-muted);
}

.st-history-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  font-weight: 600;
  color: var(--sakura-muted);
  margin-bottom: 8px;
}

.mono {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
</style>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CopyDocument, Delete, Edit, Grid, Plus, Refresh, Search, Sort } from '@element-plus/icons-vue'
import { api, type Sub2AccountItem, type Sub2GroupItem } from '../api/client'
import { accountRoutingModes } from '../api/display'
import { usePersistedRef } from '../utils/prefs'

const router = useRouter()

// ── State ──
const loading = ref(true)
const saving = ref(false)
const error = ref('')
const groups = ref<Sub2GroupItem[]>([])
const allGroups = ref<Sub2GroupItem[]>([])
const allAccounts = ref<Sub2AccountItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = usePersistedRef<number>('sub2.groups.page_size', 20, (v): v is number => typeof v === 'number' && v > 0)

// ── Filters & Sort (Sub2API style) ──
const filters = reactive({
  search: '',
  platform: '',
  status: '',
  is_exclusive: ''
})
const sortState = reactive<{ sort_by: string; sort_order: 'asc' | 'desc' }>({
  sort_by: 'sort_order',
  sort_order: 'asc'
})

// ── Column visibility (Sub2API style) ──
const toggleableColumns = [
  { key: 'id', label: 'ID' },
  { key: 'platform', label: '平台' },
  { key: 'rate_multiplier', label: '倍率' },
  { key: 'is_exclusive', label: '类型' },
  { key: 'account_count', label: '账号数' },
  { key: 'capacity', label: '容量' },
  { key: 'usage', label: '用量' },
  { key: 'models', label: '模型映射' },
  { key: 'status', label: '状态' }
] as const
const hiddenColumns = usePersistedRef<string[]>(
  'sub2.groups.hidden_columns',
  ['id'],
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

// ── Loading ──
let searchTimer: ReturnType<typeof setTimeout> | null = null
function debouncedReload() {
  if (searchTimer) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    page.value = 1
    void loadGroups()
  }, 250)
}

async function loadGroups() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.listSub2Groups({
      page: page.value,
      page_size: pageSize.value,
      search: filters.search.trim() || undefined,
      platform: filters.platform || undefined,
      status: filters.status || undefined,
      is_exclusive: filters.is_exclusive || undefined,
      sort_by: sortState.sort_by,
      sort_order: sortState.sort_order
    })
    groups.value = res.items || []
    total.value = res.total || 0
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

async function loadAuxData() {
  try {
    const [gRes, aRes] = await Promise.all([
      api.listAllSub2Groups(true),
      api.listSub2Accounts({ page: 1, page_size: 200 })
    ])
    allGroups.value = gRes.data || []
    allAccounts.value = aRes.items || []
  } catch {
    // non-fatal
  }
}

function handleFilterChange() {
  page.value = 1
  void loadGroups()
}

function handleSortChange({ prop, order }: { prop: string | null; order: string | null }) {
  if (!prop || !order) {
    sortState.sort_by = 'sort_order'
    sortState.sort_order = 'asc'
  } else {
    sortState.sort_by = prop
    sortState.sort_order = order === 'descending' ? 'desc' : 'asc'
  }
  page.value = 1
  void loadGroups()
}

// ── Create / Edit Group Dialog (Sub2API style) ──
const formDialog = ref(false)
const editingGroup = ref<Sub2GroupItem | null>(null)
const form = reactive({
  name: '',
  description: '',
  platform: 'openai' as 'openai' | 'workbuddy',
  rate_multiplier: 1,
  is_exclusive: false,
  sort_order: 100,
  routing_mode: 'ORDER' as 'ORDER' | 'SMART' | 'ROTATE',
  enabled: true,
  account_ids: [] as number[],
  copy_accounts_from_group_ids: [] as number[]
})

const copyableGroups = computed(() =>
  allGroups.value.filter(g => g.platform === form.platform)
)
const candidateAccounts = computed(() =>
  allAccounts.value.filter(a => a.platform === form.platform)
)

async function openCreateModal() {
  await loadAuxData()
  editingGroup.value = null
  form.name = ''
  form.description = ''
  form.platform = 'openai'
  form.rate_multiplier = 1
  form.is_exclusive = false
  form.sort_order = 100
  form.routing_mode = 'ORDER'
  form.enabled = true
  form.account_ids = []
  form.copy_accounts_from_group_ids = []
  formDialog.value = true
}

async function openEditModal(row: Sub2GroupItem) {
  await loadAuxData()
  editingGroup.value = row
  form.name = row.name
  form.description = row.description || ''
  form.platform = row.platform === 'workbuddy' ? 'workbuddy' : 'openai'
  form.rate_multiplier = row.rate_multiplier
  form.is_exclusive = row.is_exclusive
  form.sort_order = row.sort_order
  form.routing_mode = row.routing_mode || 'ORDER'
  form.enabled = row.enabled
  form.account_ids = [...(row.account_ids || [])]
  form.copy_accounts_from_group_ids = []
  formDialog.value = true
}

// ── Full Models Viewer Modal ──
const modelsDialog = ref(false)
const viewingModelsGroup = ref<Sub2GroupItem | null>(null)
const modelSearch = ref('')
const filteredGroupModels = computed(() => {
  const list = viewingModelsGroup.value?.models || []
  const kw = modelSearch.value.trim().toLowerCase()
  if (!kw) return list
  return list.filter(m => m.model.toLowerCase().includes(kw) || m.upstreamModel.toLowerCase().includes(kw))
})

function openModelsModal(row: Sub2GroupItem) {
  viewingModelsGroup.value = row
  modelSearch.value = ''
  modelsDialog.value = true
}

async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(`${label}已复制`)
  } catch {
    ElMessage.warning('无法访问剪贴板，请手动复制')
  }
}

function goToGroupAccounts(row: Sub2GroupItem) {
  void router.push({ path: '/accounts', query: { group: String(row.id) } })
}

function handlePlatformChange() {
  form.account_ids = []
  form.copy_accounts_from_group_ids = []
}

async function submitGroupForm() {
  if (saving.value || !form.name.trim()) return

  saving.value = true
  try {
    if (editingGroup.value) {
      await api.updateSub2Group(editingGroup.value.id, {
        name: form.name.trim(),
        description: form.description.trim(),
        rate_multiplier: form.rate_multiplier,
        is_exclusive: form.is_exclusive,
        sort_order: form.sort_order,
        routing_mode: form.routing_mode,
        enabled: form.enabled,
        account_ids: form.account_ids
      })
      ElMessage.success('分组已保存')
    } else {
      await api.createSub2Group({
        name: form.name.trim(),
        description: form.description.trim(),
        platform: form.platform,
        rate_multiplier: form.rate_multiplier,
        is_exclusive: form.is_exclusive,
        sort_order: form.sort_order,
        routing_mode: form.routing_mode,
        enabled: form.enabled,
        account_ids: form.account_ids,
        copy_accounts_from_group_ids: form.copy_accounts_from_group_ids
      })
      ElMessage.success('分组已创建')
    }
    formDialog.value = false
    await Promise.all([loadGroups(), loadAuxData()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// ── Duplicate & Delete ──
async function handleDuplicate(row: Sub2GroupItem) {
  if (saving.value) return
  saving.value = true
  try {
    await api.duplicateSub2Group(row.id)
    ElMessage.success(`已复制分组「${row.name}」`)
    await loadGroups()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function handleDelete(row: Sub2GroupItem) {
  try {
    await ElMessageBox.confirm(`确定删除分组「${row.name}」？`, '删除分组', { type: 'warning' })
  } catch {
    return
  }
  saving.value = true
  try {
    await api.deleteSub2Group(row.id)
    ElMessage.success('分组已删除')
    await loadGroups()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// ── Sort Order Modal (Sub2API style) ──
const sortDialog = ref(false)
const sortList = ref<{ id: number; name: string; platform: string; sort_order: number }[]>([])

async function openSortModal() {
  await loadAuxData()
  sortList.value = [...allGroups.value]
    .sort((a, b) => a.sort_order - b.sort_order || a.id - b.id)
    .map((g, idx) => ({ id: g.id, name: g.name, platform: g.platform, sort_order: (idx + 1) * 10 }))
  sortDialog.value = true
}

function moveSortItem(index: number, delta: -1 | 1) {
  const target = index + delta
  if (target < 0 || target >= sortList.value.length) return
  const arr = [...sortList.value]
  const [item] = arr.splice(index, 1)
  arr.splice(target, 0, item)
  arr.forEach((entry, i) => { entry.sort_order = (i + 1) * 10 })
  sortList.value = arr
}

async function saveSortOrder() {
  if (saving.value || !sortList.value.length) return
  saving.value = true
  try {
    await api.updateSub2GroupsSortOrder(sortList.value.map(item => ({ id: item.id, sort_order: item.sort_order })))
    sortDialog.value = false
    ElMessage.success('分组排序已保存')
    await loadGroups()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// ── Formatters ──
function platformLabel(platform: string) {
  if (platform === 'openai') return 'OpenAI'
  if (platform === 'workbuddy') return 'WorkBuddy'
  return platform
}
function formatUsd(micro: number) {
  return `$${(micro / 1_000_000).toFixed(4)}`
}

onMounted(loadGroups)
</script>

<template>
  <section class="workspace-page" aria-labelledby="groups-heading">
    <div class="page-heading">
      <div>
        <h1 id="groups-heading">分组管理</h1>
        <p>管理平台账号分组、计费倍率、访问类型、账号绑定与容量用量。</p>
      </div>
    </div>

    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />

    <div class="panel">
      <!-- Sub2API Groups Filter & Action Toolbar -->
      <div class="sub2-toolbar">
        <div class="sub2-filters">
          <el-input
            v-model="filters.search"
            placeholder="搜索分组名称或描述"
            :prefix-icon="Search"
            clearable
            class="filter-search"
            @input="debouncedReload"
          />
          <el-select v-model="filters.platform" placeholder="全部平台" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="OpenAI (Codex)" value="openai" />
            <el-option label="WorkBuddy" value="workbuddy" />
          </el-select>
          <el-select v-model="filters.status" placeholder="全部状态" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="正常" value="active" />
            <el-option label="已停用" value="inactive" />
          </el-select>
          <el-select v-model="filters.is_exclusive" placeholder="全部分组" clearable class="filter-select" @change="handleFilterChange">
            <el-option label="公开" value="false" />
            <el-option label="专属" value="true" />
          </el-select>
        </div>

        <div class="sub2-actions">
          <el-button :icon="Refresh" :loading="loading" title="刷新" @click="loadGroups" />

          <el-popover placement="bottom-end" trigger="click" :width="210">
            <template #reference>
              <el-button :icon="Grid">列设置</el-button>
            </template>
            <div class="col-list">
              <el-checkbox
                v-for="col in toggleableColumns"
                :key="col.key"
                :model-value="isColVisible(col.key)"
                @change="toggleCol(col.key)"
              >
                {{ col.label }}
              </el-checkbox>
            </div>
          </el-popover>

          <el-button :icon="Sort" @click="openSortModal">排序</el-button>
          <el-button type="primary" :icon="Plus" @click="openCreateModal">创建分组</el-button>
        </div>
      </div>

      <!-- Sub2API Groups Table -->
      <el-table
        v-loading="loading"
        :data="groups"
        row-key="id"
        class="sub2-table"
        empty-text="暂无分组，点击右上角「创建分组」开始配置"
        @sort-change="handleSortChange"
      >
        <el-table-column label="名称" prop="name" sortable="custom" min-width="180">
          <template #default="{ row }">
            <div class="cell-name">
              <strong>{{ row.name }}</strong>
              <span v-if="row.description" class="name-sub">{{ row.description }}</span>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('id')" label="ID" prop="id" sortable="custom" width="74">
          <template #default="{ row }"><span class="mono dim">#{{ row.id }}</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('platform')" label="平台" prop="platform" sortable="custom" width="130">
          <template #default="{ row }">
            <span class="plat-pill" :class="row.platform === 'openai' ? 'plat-openai' : 'plat-workbuddy'">
              {{ platformLabel(row.platform) }}
            </span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('rate_multiplier')" label="倍率" prop="rate_multiplier" sortable="custom" width="88">
          <template #default="{ row }"><span class="mono">{{ row.rate_multiplier }}x</span></template>
        </el-table-column>

        <el-table-column v-if="isColVisible('is_exclusive')" label="类型" prop="is_exclusive" sortable="custom" width="88">
          <template #default="{ row }">
            <el-tag size="small" :type="row.is_exclusive ? 'primary' : 'info'" effect="light">
              {{ row.is_exclusive ? '专属' : '公开' }}
            </el-tag>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('account_count')" label="账号数" prop="account_count" sortable="custom" min-width="125">
          <template #default="{ row }">
            <div class="acct-count-cell clickable-cell" title="点击查看该分组下的账号" @click="goToGroupAccounts(row)">
              <div>
                <span class="dim">可用</span>
                <strong class="text-ok">{{ row.active_account_count }}</strong>
                <span class="unit-pill">个</span>
              </div>
              <div v-if="row.rate_limited_account_count > 0">
                <span class="dim">限流</span>
                <strong class="text-warn">{{ row.rate_limited_account_count }}</strong>
                <span class="unit-pill">个</span>
              </div>
              <div>
                <span class="dim">总计</span>
                <strong>{{ row.account_count }}</strong>
                <span class="unit-pill">个</span>
              </div>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('capacity')" label="容量" width="108">
          <template #default="{ row }">
            <span class="cap-badge" :class="row.concurrency_max > 0 && row.concurrency_used >= row.concurrency_max ? 'cap-full' : row.concurrency_used > 0 ? 'cap-busy' : 'cap-idle'">
              {{ row.concurrency_used }} / {{ row.concurrency_max }}
            </span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('usage')" label="用量" min-width="138">
          <template #default="{ row }">
            <div class="usage-cell">
              <div><span class="dim">今日</span> <span>{{ formatUsd(row.today_cost_micro) }}</span></div>
              <div><span class="dim">昨日</span> <span>{{ formatUsd(row.yesterday_cost_micro) }}</span></div>
              <div><span class="dim">累计</span> <strong>{{ formatUsd(row.total_cost_micro) }}</strong></div>
            </div>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('models')" label="支持模型" min-width="220">
          <template #default="{ row }">
            <div v-if="row.account_count === 0" class="dim">暂无账号</div>
            <div v-else-if="row.models_from_accounts && row.models?.length" class="models-cell">
              <el-tag v-for="m in row.models.slice(0, 2)" :key="m.model" size="small" effect="plain" class="mono">
                {{ m.model }}
              </el-tag>
              <button type="button" class="model-more-btn" @click="openModelsModal(row)">
                {{ row.models.length > 2 ? `+${row.models.length - 2} 查看全部 (${row.models.length})` : `共 ${row.models.length} 个` }}
              </button>
            </div>
            <div v-else-if="row.models?.length" class="models-cell">
              <button type="button" class="model-more-btn" @click="openModelsModal(row)">
                默认全量（共 {{ row.models.length }} 个）
              </button>
            </div>
            <span v-else class="dim">—</span>
          </template>
        </el-table-column>

        <el-table-column v-if="isColVisible('status')" label="状态" prop="status" sortable="custom" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'active' ? 'success' : 'danger'" effect="light">
              {{ row.status === 'active' ? '正常' : '已停用' }}
            </el-tag>
          </template>
        </el-table-column>

        <el-table-column label="操作" width="210" fixed="right">
          <template #default="{ row }">
            <div class="row-actions">
              <el-button link type="primary" :icon="Edit" @click="openEditModal(row)">编辑</el-button>
              <el-button link :icon="CopyDocument" :disabled="saving" @click="handleDuplicate(row)">复制</el-button>
              <el-button link type="danger" :icon="Delete" :disabled="saving || row.key_count > 0" :title="row.key_count > 0 ? '请先吊销该分组下的 API 密钥' : ''" @click="handleDelete(row)">
                删除
              </el-button>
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
        @current-change="loadGroups"
        @size-change="() => { page = 1; loadGroups() }"
      />
    </div>

    <!-- Create / Edit Group Dialog (Sub2API style) -->
    <el-dialog
      v-model="formDialog"
      :title="editingGroup ? '编辑分组' : '创建分组'"
      width="min(620px, 94vw)"
      destroy-on-close
    >
      <el-form label-position="top" @submit.prevent="submitGroupForm">
        <el-form-item label="分组名称" required>
          <el-input v-model="form.name" maxlength="128" placeholder="输入分组名称" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="form.description" type="textarea" :rows="2" maxlength="500" placeholder="可选描述" />
        </el-form-item>
        <div class="form-grid">
          <el-form-item label="平台">
            <el-select v-model="form.platform" :disabled="Boolean(editingGroup)" style="width: 100%" @change="handlePlatformChange">
              <el-option label="OpenAI (Codex)" value="openai" />
              <el-option label="WorkBuddy" value="workbuddy" />
            </el-select>
          </el-form-item>
          <el-form-item label="计费倍率">
            <el-input-number v-model="form.rate_multiplier" :min="0.001" :max="100" :step="0.1" :precision="3" style="width: 100%" />
          </el-form-item>
        </div>

        <el-form-item v-if="!editingGroup && copyableGroups.length > 0" label="从分组复制账号（可选）">
          <el-select v-model="form.copy_accounts_from_group_ids" multiple filterable collapse-tags collapse-tags-tooltip placeholder="选择同平台源分组" style="width: 100%">
            <el-option v-for="g in copyableGroups" :key="g.id" :label="`${g.name} (${g.account_count} 个账号)`" :value="g.id" />
          </el-select>
        </el-form-item>

        <el-form-item label="绑定账号">
          <el-select v-model="form.account_ids" multiple filterable collapse-tags collapse-tags-tooltip placeholder="选择同平台账号" style="width: 100%">
            <el-option v-for="a in candidateAccounts" :key="a.id" :label="`${a.name}${a.email && a.email !== a.name ? ' (' + a.email + ')' : ''}`" :value="a.id" />
          </el-select>
        </el-form-item>

        <div class="form-grid-3">
          <el-form-item label="排序">
            <el-input-number v-model="form.sort_order" :min="0" :max="10000" :precision="0" style="width: 100%" />
          </el-form-item>
          <el-form-item label="调度策略">
            <el-select v-model="form.routing_mode" style="width: 100%">
              <el-option v-for="(mode, key) in accountRoutingModes" :key="key" :label="mode.label" :value="key" />
            </el-select>
          </el-form-item>
          <el-form-item label="分组类型">
            <div style="display: flex; align-items: center; gap: 8px; height: 32px">
              <el-switch v-model="form.is_exclusive" active-text="专属" inactive-text="公开" />
            </div>
          </el-form-item>
        </div>

        <el-form-item label="状态">
          <el-switch v-model="form.enabled" active-text="正常" inactive-text="已停用" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="formDialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" :disabled="!form.name.trim()" @click="submitGroupForm">
          {{ editingGroup ? '保存分组' : '创建分组' }}
        </el-button>
      </template>
    </el-dialog>

    <!-- Sort Order Modal (Sub2API style) -->
    <el-dialog v-model="sortDialog" title="分组排序" width="min(520px, 94vw)" destroy-on-close>
      <p class="form-hint" style="margin-bottom: 12px">调整分组显示顺序，数值越小排在越前面。</p>
      <div class="sort-list">
        <div v-for="(item, idx) in sortList" :key="item.id" class="sort-row">
          <span class="mono dim">#{{ idx + 1 }}</span>
          <strong class="sort-name">{{ item.name }}</strong>
          <span class="plat-pill" :class="item.platform === 'openai' ? 'plat-openai' : 'plat-workbuddy'">
            {{ platformLabel(item.platform) }}
          </span>
          <el-input-number v-model="item.sort_order" :min="0" :max="10000" size="small" style="width: 96px" />
          <el-button size="small" :disabled="idx === 0" @click="moveSortItem(idx, -1)">上移</el-button>
          <el-button size="small" :disabled="idx === sortList.length - 1" @click="moveSortItem(idx, 1)">下移</el-button>
        </div>
      </div>
      <template #footer>
        <el-button @click="sortDialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="saveSortOrder">保存排序</el-button>
      </template>
    </el-dialog>

    <!-- Full Models List Modal (replaces truncated tooltip) -->
    <el-dialog v-model="modelsDialog" :title="`分组支持模型（共 ${viewingModelsGroup?.models?.length ?? 0} 个）：${viewingModelsGroup?.name || ''}`" width="min(640px, 95vw)" destroy-on-close>
      <div style="display: flex; gap: 10px; align-items: center; margin-bottom: 12px">
        <el-input v-model="modelSearch" :prefix-icon="Search" placeholder="搜索模型名称或上游模型 ID" clearable style="flex: 1" />
        <el-button
          size="small"
          :icon="CopyDocument"
          @click="copyText((viewingModelsGroup?.models || []).map(m => m.model).join(','), '全部模型名称')"
        >复制全部模型</el-button>
      </div>
      <el-table :data="filteredGroupModels" size="small" max-height="380" border empty-text="没有匹配的模型">
        <el-table-column label="对外模型名" min-width="200">
          <template #default="{ row }"><code class="mono">{{ row.model }}</code></template>
        </el-table-column>
        <el-table-column label="上游模型 ID" min-width="200">
          <template #default="{ row }"><code class="mono dim">{{ row.upstreamModel }}</code></template>
        </el-table-column>
        <el-table-column label="操作" width="84">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="copyText(row.model, row.model)">复制</el-button>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="modelsDialog = false">关闭</el-button>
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
.sub2-table :deep(.el-table__header .cell) { white-space: nowrap; }
.cell-name { display: flex; flex-direction: column; line-height: 1.38; gap: 1px; }
.name-sub { font-size: 12px; color: var(--text-dim); }
.mono { font-family: var(--mono); font-size: 12px; }
.plat-pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
.plat-openai { background: rgba(16, 185, 129, 0.13); color: #059669; }
.plat-workbuddy { background: rgba(79, 70, 229, 0.12); color: #4f46e5; }
:global(html.dark) .plat-openai { background: rgba(16, 185, 129, 0.18); color: #34d399; }
:global(html.dark) .plat-workbuddy { background: rgba(99, 102, 241, 0.22); color: #a5b4fc; }
.acct-count-cell, .usage-cell { display: flex; flex-direction: column; gap: 2px; font-size: 12px; line-height: 1.4; font-variant-numeric: tabular-nums; }
.text-ok { color: var(--ok); font-weight: 600; margin: 0 3px; }
.text-warn { color: var(--warn); font-weight: 600; margin: 0 3px; }
.unit-pill { display: inline-block; padding: 0 5px; border-radius: 5px; background: var(--panel-2); border: 1px solid var(--border-subtle); font-size: 11px; margin-left: 3px; }
.cap-badge { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 7px; font-size: 12px; font-variant-numeric: tabular-nums; font-weight: 600; }
.cap-idle { background: var(--panel-2); color: var(--text-dim); border: 1px solid var(--border-subtle); }
.cap-busy { background: rgba(245, 158, 11, 0.14); color: #b45309; }
.cap-full { background: rgba(239, 68, 68, 0.14); color: #dc2626; }
:global(html.dark) .cap-busy { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
:global(html.dark) .cap-full { background: rgba(239, 68, 68, 0.2); color: #f87171; }
.model-summary { font-size: 12px; font-weight: 500; color: var(--accent); cursor: help; border-bottom: 1px dashed color-mix(in srgb, var(--accent) 45%, transparent); }
.models-cell { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.model-more-btn { border: 1px dashed color-mix(in srgb, var(--accent) 40%, var(--border)); background: var(--accent-soft); color: var(--accent); border-radius: 6px; padding: 2px 8px; font-size: 11.5px; font-weight: 600; cursor: pointer; transition: background-color 0.14s ease; }
.model-more-btn:hover { background: color-mix(in srgb, var(--accent) 16%, var(--panel)); }
.clickable-cell { cursor: pointer; border-radius: 6px; padding: 2px 4px; margin: -2px -4px; transition: background-color 0.14s ease; }
.clickable-cell:hover { background: var(--accent-soft); }
.row-actions { display: flex; align-items: center; gap: 10px; white-space: nowrap; }
.table-pagination { padding: 14px 20px; justify-content: flex-end; }
.col-list { display: flex; flex-direction: column; gap: 4px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0 14px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0 12px; }
.models-section { border-top: 1px solid var(--border-subtle); padding-top: 14px; margin-top: 6px; }
.models-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.models-list { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; max-height: 280px; overflow-y: auto; padding-right: 4px; }
.model-row { display: grid; grid-template-columns: 1fr auto 1fr auto; align-items: center; gap: 8px; }
.sort-list { display: flex; flex-direction: column; gap: 8px; max-height: 360px; overflow-y: auto; }
.sort-row { display: flex; align-items: center; gap: 8px; padding: 9px 12px; border: 1px solid var(--border); background: var(--panel-2); border-radius: 10px; }
.sort-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>

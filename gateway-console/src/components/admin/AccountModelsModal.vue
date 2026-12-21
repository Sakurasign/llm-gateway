<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { Check, Download, Plus, Refresh, Search } from '@element-plus/icons-vue'
import { api, type Sub2AccountItem, type Sub2DiscoveredModel } from '../../api/client'

const props = defineProps<{
  modelValue: boolean
  account: Sub2AccountItem | null
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
  (e: 'saved', updated: Sub2AccountItem): void
}>()

const visible = computed({
  get: () => props.modelValue,
  set: v => emit('update:modelValue', v)
})

const fetching = ref(false)
const saving = ref(false)
const search = ref('')
const onlySelected = ref(false)
const customModelInput = ref('')
const fetchSource = ref<string>('')
const fetchWarning = ref<string>('')
const fetchMessage = ref<string>('')

const availableModels = ref<Sub2DiscoveredModel[]>([])
const selectedSet = ref<Set<string>>(new Set())

watch(
  () => [props.modelValue, props.account?.id] as const,
  ([open]) => {
    if (!open || !props.account) return
    search.value = ''
    onlySelected.value = false
    customModelInput.value = ''
    fetchSource.value = ''
    fetchWarning.value = ''
    fetchMessage.value = ''
    const existing = props.account.selected_models || []
    selectedSet.value = new Set(existing)

    const merged = new Map<string, Sub2DiscoveredModel>()
    for (const m of props.account.discovered_models || []) {
      if (m.id) merged.set(m.id, m)
    }
    for (const id of existing) {
      if (id && !merged.has(id)) {
        merged.set(id, { id, display_name: id, source: 'saved' })
      }
    }
    availableModels.value = Array.from(merged.values())
  },
  { immediate: true }
)

const filteredModels = computed(() => {
  const kw = search.value.trim().toLowerCase()
  return availableModels.value.filter(m => {
    if (onlySelected.value && !selectedSet.value.has(m.id)) return false
    if (!kw) return true
    return (
      m.id.toLowerCase().includes(kw) ||
      (m.display_name || '').toLowerCase().includes(kw) ||
      (m.description || '').toLowerCase().includes(kw)
    )
  })
})

const selectedCount = computed(() => selectedSet.value.size)

function toggleModel(id: string) {
  const next = new Set(selectedSet.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  selectedSet.value = next
}

function selectAllVisible() {
  const next = new Set(selectedSet.value)
  for (const m of filteredModels.value) next.add(m.id)
  selectedSet.value = next
}

function invertVisible() {
  const next = new Set(selectedSet.value)
  for (const m of filteredModels.value) {
    if (next.has(m.id)) next.delete(m.id)
    else next.add(m.id)
  }
  selectedSet.value = next
}

function clearSelection() {
  selectedSet.value = new Set()
}

function addCustomModel() {
  const raw = customModelInput.value.trim()
  if (!raw) return
  const parts = raw.split(/[\s,;，]+/).map(s => s.trim()).filter(Boolean)
  const nextSet = new Set(selectedSet.value)
  const existingIds = new Set(availableModels.value.map(m => m.id))
  const appended: Sub2DiscoveredModel[] = []
  for (const id of parts) {
    nextSet.add(id)
    if (!existingIds.has(id)) {
      existingIds.add(id)
      appended.push({ id, display_name: id, description: '手动添加', source: 'custom' })
    }
  }
  if (appended.length) {
    availableModels.value = [...appended, ...availableModels.value]
  }
  selectedSet.value = nextSet
  customModelInput.value = ''
}

async function handleFetchModels() {
  if (!props.account || fetching.value) return
  fetching.value = true
  fetchWarning.value = ''
  fetchMessage.value = ''
  try {
    const res = await api.fetchSub2AccountModels(props.account.id)
    fetchSource.value = res.source
    fetchWarning.value = res.warning || ''
    fetchMessage.value = res.message || ''

    const merged = new Map<string, Sub2DiscoveredModel>()
    for (const m of res.models || []) {
      if (m.id) merged.set(m.id, m)
    }
    for (const id of selectedSet.value) {
      if (!merged.has(id)) {
        merged.set(id, { id, display_name: id, source: 'saved' })
      }
    }
    availableModels.value = Array.from(merged.values())
    if (res.source === 'upstream') {
      ElMessage.success(res.message || `已获取到 ${res.models.length} 个订阅模型`)
    } else if (res.warning) {
      ElMessage.warning(res.message || '实时获取受限，已加载平台模型目录')
    } else {
      ElMessage.success(res.message || `已加载 ${res.models.length} 个模型`)
    }
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    fetching.value = false
  }
}

async function handleSave() {
  if (!props.account || saving.value) return
  saving.value = true
  try {
    const list = Array.from(selectedSet.value)
    const updated = await api.updateSub2AccountModels(props.account.id, list)
    ElMessage.success(
      list.length > 0
        ? `已保存 ${list.length} 个启用模型，并自动同步至所属分组路由`
        : '已清空模型限制（该账号将使用平台默认模型）'
    )
    emit('saved', updated)
    visible.value = false
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <el-dialog
    v-model="visible"
    :title="`账号支持模型配置：${account?.name || ''}`"
    width="min(780px, 95vw)"
    destroy-on-close
  >
    <div v-if="account" class="am-root">
      <!-- Top Hero Bar with One-Click Fetch -->
      <div class="am-hero">
        <div class="am-hero-info">
          <div class="am-hero-title">
            <span class="am-acct-name">{{ account.name }}</span>
            <el-tag size="small" effect="plain">{{ account.platform === 'openai' ? 'OpenAI / Codex' : account.platform }}</el-tag>
            <el-tag v-if="account.plan_type" size="small" type="info" effect="plain">{{ account.plan_type }}</el-tag>
          </div>
          <div class="am-hero-desc">
            点击「一键获取模型」实时拉取该订阅号可用的全部模型，自由勾选需要对外开放的模型；保存后会自动同步到所属分组的可用模型列表。
          </div>
        </div>
        <el-button
          type="primary"
          :icon="fetching ? Refresh : Download"
          :loading="fetching"
          @click="handleFetchModels"
        >
          一键获取模型
        </el-button>
      </div>

      <el-alert
        v-if="fetchWarning"
        :title="fetchWarning"
        type="warning"
        show-icon
        :closable="false"
      />
      <el-alert
        v-else-if="fetchMessage"
        :title="fetchMessage"
        type="success"
        show-icon
        :closable="false"
      />

      <!-- Toolbar: Search + Quick Actions + Manual Add -->
      <div class="am-toolbar">
        <el-input
          v-model="search"
          :prefix-icon="Search"
          placeholder="搜索模型名称或描述（如 gpt-5.4、codex）..."
          clearable
          class="am-search"
        />
        <div class="am-quick-btns">
          <el-button size="small" @click="onlySelected = !onlySelected" :type="onlySelected ? 'primary' : 'default'" plain>
            {{ onlySelected ? `仅看已选 (${selectedCount})` : `已选 ${selectedCount}` }}
          </el-button>
          <el-button size="small" @click="selectAllVisible" :disabled="filteredModels.length === 0">全选当前</el-button>
          <el-button size="small" @click="invertVisible" :disabled="filteredModels.length === 0">反选</el-button>
          <el-button size="small" @click="clearSelection" :disabled="selectedCount === 0">清空</el-button>
        </div>
      </div>

      <!-- Manual Custom Model Add -->
      <div class="am-manual-row">
        <el-input
          v-model="customModelInput"
          size="small"
          placeholder="手动补充自定义模型 ID（支持逗号/空格分隔多个），按回车添加"
          @keyup.enter="addCustomModel"
        >
          <template #append>
            <el-button :icon="Plus" @click="addCustomModel">添加</el-button>
          </template>
        </el-input>
      </div>

      <!-- Empty Hint -->
      <div v-if="availableModels.length === 0" class="am-empty">
        <p>该账号尚未拉取过模型列表。</p>
        <el-button type="primary" plain :loading="fetching" @click="handleFetchModels">
          立即一键获取订阅模型
        </el-button>
      </div>

      <!-- Selectable Model Cards Grid -->
      <div v-else class="am-grid">
        <div
          v-for="m in filteredModels"
          :key="m.id"
          class="am-card"
          :class="{ 'is-selected': selectedSet.has(m.id) }"
          @click="toggleModel(m.id)"
        >
          <div class="am-card-check">
            <span class="am-checkbox" :class="{ checked: selectedSet.has(m.id) }">
              <el-icon v-if="selectedSet.has(m.id)"><Check /></el-icon>
            </span>
          </div>
          <div class="am-card-body">
            <div class="am-card-top">
              <span class="am-model-id mono">{{ m.id }}</span>
              <span v-if="m.source === 'upstream'" class="am-src-tag live">实时</span>
              <span v-else-if="m.source === 'custom'" class="am-src-tag custom">手动</span>
            </div>
            <div v-if="m.display_name && m.display_name !== m.id" class="am-model-name">
              {{ m.display_name }}
            </div>
            <div v-if="m.description" class="am-model-desc">{{ m.description }}</div>
          </div>
        </div>
      </div>
    </div>

    <template #footer>
      <div class="am-footer">
        <span class="am-footer-hint">
          已勾选 <strong>{{ selectedCount }}</strong> 个模型
          <template v-if="selectedCount === 0">（留空表示不限制，按平台默认模型开放）</template>
        </span>
        <div class="am-footer-actions">
          <el-button @click="visible = false">取消</el-button>
          <el-button type="primary" :loading="saving" @click="handleSave">
            保存模型配置
          </el-button>
        </div>
      </div>
    </template>
  </el-dialog>
</template>

<style scoped>
.am-root {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.am-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--sakura-primary-soft, #eef2ff);
  border: 1px solid rgba(99, 102, 241, 0.22);
}

.am-hero-info {
  min-width: 0;
  flex: 1;
}

.am-hero-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.am-acct-name {
  font-weight: 700;
  font-size: 14px;
  color: var(--sakura-text);
}

.am-hero-desc {
  margin-top: 4px;
  font-size: 12px;
  color: var(--sakura-muted);
  line-height: 1.5;
}

.am-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.am-search {
  flex: 1;
  min-width: 220px;
}

.am-quick-btns {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.am-quick-btns :deep(.el-button + .el-button) {
  margin-left: 0;
}

.am-manual-row {
  display: flex;
}

.am-empty {
  border: 1px dashed var(--sakura-border);
  border-radius: 12px;
  padding: 36px 20px;
  text-align: center;
  color: var(--sakura-muted);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.am-empty p {
  margin: 0;
  font-size: 13px;
}

.am-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  max-height: 390px;
  overflow-y: auto;
  padding: 2px 4px 4px 2px;
}

.am-card {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--sakura-border);
  background: var(--sakura-surface);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
  user-select: none;
}

.am-card:hover {
  border-color: var(--sakura-primary);
}

.am-card.is-selected {
  border-color: var(--sakura-primary);
  background: rgba(99, 102, 241, 0.07);
  box-shadow: 0 0 0 1px rgba(99, 102, 241, 0.18);
}

.am-card-check {
  padding-top: 2px;
}

.am-checkbox {
  width: 17px;
  height: 17px;
  border-radius: 5px;
  border: 1.5px solid var(--sakura-border-strong, #cbd5e1);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  color: #fff;
  background: var(--sakura-surface);
  transition: all 0.15s ease;
}

.am-checkbox.checked {
  background: var(--sakura-primary);
  border-color: var(--sakura-primary);
}

.am-card-body {
  min-width: 0;
  flex: 1;
}

.am-card-top {
  display: flex;
  align-items: center;
  gap: 6px;
  justify-content: space-between;
}

.am-model-id {
  font-size: 13px;
  font-weight: 600;
  color: var(--sakura-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.am-src-tag {
  font-size: 10px;
  padding: 1px 6px;
  border-radius: 999px;
  font-weight: 600;
  flex-shrink: 0;
}

.am-src-tag.live {
  background: rgba(16, 185, 129, 0.12);
  color: #059669;
}

.am-src-tag.custom {
  background: rgba(99, 102, 241, 0.12);
  color: var(--sakura-primary);
}

.am-model-name {
  margin-top: 2px;
  font-size: 11.5px;
  color: var(--sakura-muted);
}

.am-model-desc {
  margin-top: 3px;
  font-size: 11.5px;
  color: var(--sakura-muted);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  line-height: 1.4;
}

.am-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.am-footer-hint {
  font-size: 12.5px;
  color: var(--sakura-muted);
}

.am-footer-actions {
  display: flex;
  gap: 8px;
}

.mono {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

@media (max-width: 640px) {
  .am-grid {
    grid-template-columns: 1fr;
  }
}
</style>

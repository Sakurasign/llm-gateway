<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Plus, Refresh, Search, Upload, User } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, consoleSession, refreshSession, type ManagedUser, type SubscriptionPool, type UserImportResult } from '../api/client'
import { displayTime } from '../api/display'

const users = ref<ManagedUser[]>([])
const search = ref('')
const username = ref('')
const password = ref('')
const error = ref('')
const formError = ref('')
const loading = ref(false)
const busy = ref(false)
const showForm = ref(false)
const showImport = ref(false)
const importText = ref('')
const importError = ref('')
const importResult = ref<UserImportResult>()
const importing = ref(false)
const roleBusy = ref<number>()
const canDemote = computed(() => consoleSession.value?.role === 'SUPER_ADMIN')
const roleLabel = { USER: '普通用户', ADMIN: '管理员', SUPER_ADMIN: '超级管理员' }
const creditUser = ref<ManagedUser>()
const creditUsd = ref<number>()
const creditBusy = ref(false)
const creditError = ref('')
const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', minimumFractionDigits: 2, maximumFractionDigits: 6 })
const groupUser = ref<ManagedUser>()
const selectedGroupIds = ref<number[]>([])
const pools = ref<SubscriptionPool[]>([])
const groupLoading = ref(false)
const groupBusy = ref(false)
const groupError = ref('')
const groupOptionsReady = ref(false)

async function openGroups(user: ManagedUser) {
  selectedGroupIds.value = [...(user.legacy_key_group_ids ?? [])]
  groupUser.value = user
  groupLoading.value = true
  groupError.value = ''
  pools.value = []
  groupOptionsReady.value = false
  try {
    pools.value = (await api.subscriptionPools()).data
    groupOptionsReady.value = true
  }
  catch (e) { groupError.value = (e as Error).message }
  finally { groupLoading.value = false }
}

async function saveGroups() {
  const user = groupUser.value
  if (!user || !groupOptionsReady.value || groupBusy.value) return
  groupBusy.value = true
  groupError.value = ''
  try {
    const result = await api.setLegacyKeyGroups(user.id, selectedGroupIds.value)
    user.legacy_key_group_ids = result.groupIds
    groupUser.value = undefined
    ElMessage.success('分组权限已更新')
  } catch (e) { groupError.value = (e as Error).message }
  finally { groupBusy.value = false }
}


async function changeRole(user: ManagedUser) {
  if (roleBusy.value || user.role === 'SUPER_ADMIN' || (user.role === 'ADMIN' && !canDemote.value)) return
  const role = user.role === 'ADMIN' ? 'USER' : 'ADMIN'
  try {
    await ElMessageBox.confirm(`将「${user.username}」设为${roleLabel[role]}？`, '调整权限', { type: 'warning' })
  } catch { return }
  if (roleBusy.value) return
  roleBusy.value = user.id
  try {
    const result = await api.setUserRole(user.id, role)
    user.role = result.role
    ElMessage.success('账号权限已更新')
    await refreshSession().catch(() => {})
  } catch (e) { ElMessage.error((e as Error).message) }
  finally { roleBusy.value = undefined }
}

function openCredit(user: ManagedUser) {
  creditUser.value = user
  creditUsd.value = undefined
  creditError.value = ''
}

async function credit() {
  if (!creditUser.value || !creditUsd.value || creditBusy.value) return
  creditBusy.value = true
  creditError.value = ''
  try {
    const result = await api.addCredit(creditUser.value.id, creditUsd.value)
    creditUser.value.balance_micro = result.balance_micro
    creditUser.value = undefined
    ElMessage.success('已增加余额')
  } catch (e) { creditError.value = (e as Error).message }
  finally { creditBusy.value = false }
}
const visible = computed(() => users.value.filter(user => user.username.toLowerCase().includes(search.value.trim().toLowerCase())))

async function load() {
  loading.value = true
  error.value = ''
  try { users.value = (await api.users()).data }
  catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}

function openForm() {
  username.value = ''
  password.value = ''
  formError.value = ''
  showForm.value = true
}

async function create() {
  if (busy.value) return
  busy.value = true
  formError.value = ''
  try {
    await api.createUser(username.value.trim(), password.value)
    showForm.value = false
    password.value = ''
    ElMessage.success('用户已创建')
    await load()
  } catch (e) { formError.value = (e as Error).message }
  finally { busy.value = false }
}

function resetImport() {
  importText.value = ''
  importError.value = ''
  importResult.value = undefined
}

async function importUsers() {
  if (importing.value || !importText.value.trim()) return
  importing.value = true
  importError.value = ''
  try {
    importResult.value = await api.importUsers(importText.value)
    importText.value = ''
    if (importResult.value.imported > 0) await load()
  } catch (e) { importError.value = (e as Error).message }
  finally { importing.value = false }
}

onMounted(load)
</script>

<template>
  <section class="workspace-page">
    <div class="page-heading">
      <div><h1>用户管理</h1><p>管理用户账号、权限和美元余额</p></div>
      <div class="page-actions">
        <el-button :icon="Plus" @click="openForm">创建用户</el-button>
        <el-button type="primary" :icon="Upload" @click="showImport = true">一键导入</el-button>
      </div>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />
    <section class="console-card">
      <div class="console-toolbar">
        <el-input v-model="search" aria-label="搜索用户" placeholder="搜索用户名" :prefix-icon="Search" clearable />
        <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      </div>
      <el-table :data="visible" v-loading="loading" :empty-text="users.length ? '没有匹配的用户' : '还没有普通用户'">
        <el-table-column label="用户" min-width="165"><template #default="{ row }"><el-icon><User /></el-icon> {{ row.username }}</template></el-table-column>
        <el-table-column label="权限" min-width="110"><template #default="{ row }"><el-tag :type="row.role === 'USER' ? 'info' : 'primary'" round>{{ roleLabel[row.role as ManagedUser['role']] }}</el-tag></template></el-table-column>
        <el-table-column label="状态" min-width="81"><template #default><el-tag type="success" round>启用</el-tag></template></el-table-column>
        <el-table-column label="余额（USD）" min-width="120"><template #default="{ row }">{{ usd.format(row.balance_micro / 1_000_000) }}</template></el-table-column>
        <el-table-column prop="active_keys" label="启用密钥" min-width="90" />
        <el-table-column label="最近登录" min-width="148"><template #default="{ row }">{{ displayTime(row.last_login_at, '尚未登录') }}</template></el-table-column>
        <el-table-column label="创建时间" min-width="148"><template #default="{ row }">{{ displayTime(row.created_at) }}</template></el-table-column>
        <el-table-column label="操作" min-width="251"><template #default="{ row }">
          <el-button link type="primary" @click="openCredit(row)">增加额度</el-button>
          <el-button v-if="canDemote && Array.isArray(row.legacy_key_group_ids)" link type="primary" @click="openGroups(row)">可用分组</el-button>
          <el-button link type="primary" v-if="row.role === 'USER' || (row.role === 'ADMIN' && canDemote)" :loading="roleBusy === row.id"
            :disabled="roleBusy != null" @click="changeRole(row)">{{ row.role === 'ADMIN' ? '设为普通用户' : '设为管理员' }}</el-button>
        </template></el-table-column>
      </el-table>
    </section>
    <el-dialog :model-value="!!creditUser" title="增加美元额度" width="min(430px, 94vw)" :close-on-click-modal="!creditBusy" @update:model-value="!$event && !creditBusy && (creditUser = undefined)">
      <el-form v-if="creditUser" label-position="top" @submit.prevent="credit">
        <p class="dim">{{ creditUser.username }} · 当前余额 {{ usd.format(creditUser.balance_micro / 1_000_000) }}</p>
        <el-form-item label="增加金额（USD）"><el-input-number v-model="creditUsd" aria-label="增加金额（USD）" :min="0.000001" :max="1000000" :step="1" :controls="false" placeholder="例如 10" /></el-form-item>
        <el-alert v-if="creditError" :title="creditError" type="error" :closable="false" />
      </el-form>
      <template #footer>
        <el-button :disabled="creditBusy" @click="creditUser = undefined">取消</el-button>
        <el-button type="primary" :loading="creditBusy" :disabled="!creditUsd" @click="credit">确认加额</el-button>
      </template>
    </el-dialog>
    <el-dialog :model-value="!!groupUser" title="可用分组" width="min(460px, 94vw)"
      :close-on-click-modal="false" :close-on-press-escape="!groupBusy && !groupLoading" :show-close="!groupBusy && !groupLoading"
      @update:model-value="!$event && !groupBusy && !groupLoading && (groupUser = undefined)">
      <el-form v-if="groupUser" label-position="top" @submit.prevent="saveGroups">
        <el-form-item :label="`${groupUser.username} 可使用的分组`">
          <el-select v-model="selectedGroupIds" aria-label="选择可用分组" multiple filterable clearable
            :loading="groupLoading" :disabled="groupLoading || groupBusy" placeholder="选择分组" style="width: 100%">
            <el-option label="通用渠道" :value="0" />
            <el-option v-for="pool in pools" :key="pool.id" :value="pool.id" :label="pool.name + (pool.enabled ? '' : '（停用）')" />
          </el-select>
          <span class="form-hint">用户可在选中的分组自建 API 密钥。移除分组会撤销对应的现有密钥。</span>
        </el-form-item>
        <el-alert v-if="groupError" :title="groupError" type="error" :closable="false" />
      </el-form>
      <template #footer>
        <el-button :disabled="groupBusy || groupLoading" @click="groupUser = undefined">取消</el-button>
        <el-button type="primary" :loading="groupBusy" :disabled="!groupOptionsReady" @click="saveGroups">保存分组</el-button>
      </template>
    </el-dialog>
    <el-dialog v-model="showImport" title="导入普通用户" width="min(540px, 94vw)" destroy-on-close
      :close-on-click-modal="!importing" :close-on-press-escape="!importing" :show-close="!importing" @closed="resetImport">
      <template v-if="!importResult">
        <el-form label-position="top" @submit.prevent="importUsers">
          <el-form-item label="账号和密码">
            <el-input v-model="importText" type="textarea" :rows="7" aria-label="账号和密码"
              autocomplete="off" :spellcheck="false" :disabled="importing" placeholder="每行一个账号，账号和密码用空格或 Tab 分开" />
            <span class="form-hint">每次最多 100 个。密码至少 12 位，最多 72 字节。</span>
          </el-form-item>
          <el-alert v-if="importError" :title="importError" type="error" :closable="false" />
        </el-form>
      </template>
      <template v-else>
        <el-alert :title="`成功导入 ${importResult.imported} 个，跳过 ${importResult.issues.length} 行`"
          :type="importResult.issues.length ? 'warning' : 'success'" :closable="false" />
        <el-table v-if="importResult.issues.length" :data="importResult.issues" max-height="240">
          <el-table-column prop="line" label="行号" width="70" />
          <el-table-column prop="message" label="跳过原因" />
        </el-table>
      </template>
      <template #footer>
        <el-button :disabled="importing" @click="showImport = false">{{ importResult ? '关闭' : '取消' }}</el-button>
        <el-button v-if="importResult" type="primary" @click="resetImport">继续导入</el-button>
        <el-button v-else type="primary" :loading="importing" :disabled="!importText.trim()" @click="importUsers">导入账号</el-button>
      </template>
    </el-dialog>
    <el-dialog v-model="showForm" title="创建用户" width="min(450px, 94vw)" destroy-on-close>
      <el-form label-position="top" @submit.prevent="create">
        <el-form-item label="用户名"><el-input v-model="username" aria-label="用户名" autocomplete="off" maxlength="64" /></el-form-item>
        <el-form-item label="初始密码"><el-input v-model="password" aria-label="初始密码" type="password" autocomplete="new-password" show-password /></el-form-item>
        <el-alert v-if="formError" :title="formError" type="error" :closable="false" />
      </el-form>
      <template #footer>
        <el-button @click="showForm = false">取消</el-button>
        <el-button type="primary" :loading="busy" :disabled="!username.trim() || password.length < 12" @click="create">创建用户</el-button>
      </template>
    </el-dialog>
  </section>
</template>

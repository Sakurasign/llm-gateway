<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Plus, Refresh } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, type SubscriptionPool } from '../api/client'

type Provider = SubscriptionPool['provider']
const router = useRouter()
const providers: Record<Provider, string> = { codex_subscription: 'ChatGPT / Codex', workbuddy: 'WorkBuddy' }
const pools = ref<SubscriptionPool[]>([])
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const dialog = ref(false)
const name = ref('')
const provider = ref<Provider>('codex_subscription')
const models = ref([{ model: '', upstreamModel: '' }])
const accounts = ref('')
const batch = ref<string[]>([])
const completed = ref<string[]>([])
const selected = ref('')
function pasteNames(event: ClipboardEvent) {
  const lines = event.clipboardData?.getData('text/plain').split(/\r?\n/).map(s => s.trim()).filter(Boolean) ?? []
  const valid = lines.filter(s => /^[\p{L}\p{N}_.@+-]{1,100}$/u.test(s) && !s.includes('----'))
  const names = [...new Set([...batch.value, ...valid])]
  if (names.length > 1000) { ElMessage.warning('最多整理 1,000 个账号名'); return }
  batch.value = names
  if (valid.length !== lines.length) ElMessage.warning(`跳过 ${lines.length - valid.length} 行，请只粘贴账号名`)
}
const authDialog = ref(false)
const authPool = ref<SubscriptionPool>()
const realm = ref('cn')
const pending = ref<{ url: string; state: string }>()
const callback = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try { pools.value = (await api.subscriptionPools()).data }
  catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}

function open() {
  name.value = ''
  provider.value = 'codex_subscription'
  models.value = [{ model: '', upstreamModel: '' }]
  accounts.value = ''
  dialog.value = true
}

async function create() {
  if (saving.value) return
  const routes = models.value.map(row => ({ model: row.model.trim(), upstreamModel: row.upstreamModel.trim() }))
  if (!name.value.trim() || routes.some(row => !row.model || !row.upstreamModel)) {
    ElMessage.warning('请填写分组名称和模型映射。')
    return
  }
  let credentials: unknown
  try { credentials = accounts.value.trim() ? JSON.parse(accounts.value) : [] }
  catch { ElMessage.warning('请粘贴有效的账号 JSON。'); return }
  if (!Array.isArray(credentials)) {
    ElMessage.warning('账号 JSON 必须为数组。')
    return
  }
  saving.value = true
  try {
    await api.createSubscriptionPool({ name: name.value.trim(), provider: provider.value, models: routes, accounts: credentials })
    dialog.value = false
    accounts.value = ''
    ElMessage.success('分组已创建')
    await load()
  } catch (e) { ElMessage.error((e as Error).message) }
  finally { saving.value = false }
}

async function toggle(pool: SubscriptionPool) {
  if (pool.enabled) {
    try { await ElMessageBox.confirm(`停用「${pool.name}」后，已有密钥也无法继续访问此分组。`, '停用分组', { type: 'warning' }) }
    catch { return }
  }
  try { await api.setSubscriptionPoolEnabled(pool.id, !pool.enabled); await load() }
  catch (e) { ElMessage.error((e as Error).message) }
}

function authorize(pool: SubscriptionPool) {
  authPool.value = pool
  realm.value = 'cn'
  pending.value = undefined
  callback.value = ''
  authDialog.value = true
}

async function startAuthorization() {
  if (!authPool.value || saving.value) return
  saving.value = true
  try { pending.value = await api.beginSubscriptionOAuth(authPool.value.id, realm.value) }
  catch (e) { ElMessage.error((e as Error).message) }
  finally { saving.value = false }
}

async function confirmAuthorization() {
  if (!authPool.value || !pending.value || saving.value) return
  if (authPool.value.provider === 'codex_subscription' && !callback.value.trim()) {
    ElMessage.warning('请粘贴完整的 localhost 回调地址。')
    return
  }
  saving.value = true
  try {
    await api.confirmSubscriptionOAuth(authPool.value.id, pending.value.state, callback.value.trim())
    authDialog.value = false
    ElMessage.success('账号已授权')
    await load()
  } catch (e) { ElMessage.error((e as Error).message) }
  finally { saving.value = false }
}

const modelLabels = (pool: SubscriptionPool) => pool.models.map(row => row.model).join("、")

onMounted(load)
</script>

<template>
  <section class="workspace-page" aria-labelledby="subscription-pools-heading">
    <div class="page-heading">
      <div><h1 id="subscription-pools-heading">分组管理</h1><p>用户创建 API 密钥时可选择已启用的分组。</p></div>
      <div><el-button @click="router.push('/codex-tools')">GPT 提号 / 换 2FA</el-button><el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button><el-button type="primary" :icon="Plus" @click="open">创建分组</el-button></div>
    </div>
    <el-alert v-if="error" class="page-error" type="error" :title="error" :closable="false" />
    <section class="console-card" style="margin-bottom:16px">
      <h3>批量待授权清单</h3>
      <p class="dim">每行一个账号名，无需邮箱。不要粘贴密码或密钥。清单只保留在当前页，不会替你登录或绑定身份。</p>
      <input class="paste-names" aria-label="批量粘贴账号名" autocomplete="off" placeholder="在此粘贴多行账号名，自动去重" @paste.prevent="pasteNames" @beforeinput.prevent />
      <div v-if="batch.length" class="console-toolbar" style="margin-top:12px">
        <el-select v-model="selected" placeholder="选择待办账号" aria-label="待办账号" filterable style="width:min(260px,100%)">
          <el-option v-for="item in batch" :key="item" :value="item" :label="item" :disabled="completed.includes(item)" />
        </el-select>
        <span>已核对 {{ completed.length }} / {{ batch.length }}</span>
        <el-button :disabled="!selected" @click="completed.push(selected); selected = ''">标记已核对</el-button>
        <el-button @click="batch = []; completed = []; selected = ''">清空清单</el-button>
      </div>
    </section>
    <section class="console-card">
      <el-table v-loading="loading" :data="pools" empty-text="暂无订阅分组">
        <el-table-column prop="name" label="分组" min-width="145" />
        <el-table-column label="平台" min-width="135"><template #default="{ row }">{{ providers[row.provider as Provider] }}</template></el-table-column>
        <el-table-column label="有效账号" min-width="100"><template #default="{ row }">{{ row.active_count }} / {{ row.account_count }}</template></el-table-column>
        <el-table-column label="模型映射" min-width="160" show-overflow-tooltip><template #default="{ row }">{{ modelLabels(row) }}</template></el-table-column>
        <el-table-column label="状态" width="105"><template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? '已启用' : '已停用' }}</el-tag></template></el-table-column>
        <el-table-column label="操作" width="155"><template #default="{ row }"><el-button type="primary" link @click="authorize(row)">授权账号</el-button><el-button type="primary" link @click="toggle(row)">{{ row.enabled ? '停用' : '启用' }}</el-button></template></el-table-column>
      </el-table>
    </section>
    <el-dialog v-model="dialog" title="创建订阅分组" width="min(620px, 94vw)" :close-on-click-modal="false" @closed="accounts = ''">
      <el-form label-position="top" @submit.prevent="create">
        <el-form-item label="分组名称"><el-input v-model="name" aria-label="分组名称" maxlength="128" /></el-form-item>
        <el-form-item label="平台"><el-select v-model="provider" aria-label="平台"><el-option v-for="(label, id) in providers" :key="id" :value="id" :label="label" /></el-select></el-form-item>
        <el-form-item label="模型映射">
          <div class="subscription-fields">
            <div v-for="(route, index) in models" :key="index" class="subscription-row">
              <el-input v-model="route.model" aria-label="客户端模型" placeholder="客户端模型" />
              <el-input v-model="route.upstreamModel" aria-label="上游模型" placeholder="上游官方模型 ID" />
              <el-button :disabled="models.length === 1" @click="models.splice(index, 1)">移除</el-button>
            </div>
            <el-button :icon="Plus" @click="models.push({ model: '', upstreamModel: '' })">添加模型</el-button>
            <p v-if="provider === 'workbuddy'" class="dim">WorkBuddy 模型统一免费（不设价格）且默认全部开放；上游 ID 中国站可直接填模型名或加 cn: 前缀，国际站加 global: 前缀。</p>
          </div>
        </el-form-item>
        <el-form-item label="账号 JSON（可选）">
          <el-input v-model="accounts" type="textarea" aria-label="账号 JSON" :rows="4" autocomplete="off" spellcheck="false" placeholder="粘贴账号数组" />
          <p class="dim">可在创建分组后通过浏览器授权。导入时每个账号须含 access_token、expires_at（Unix 秒）和 {{ provider === 'codex_subscription' ? 'chatgpt_account_id' : 'uid、realm（cn 或 global）' }}。</p>
        </el-form-item>
      </el-form>
      <template #footer><el-button :disabled="saving" @click="dialog = false">取消</el-button><el-button type="primary" :loading="saving" @click="create">创建分组</el-button></template>
    </el-dialog>
    <el-dialog v-model="authDialog" title="授权账号" width="min(500px, 94vw)" :close-on-click-modal="false" @closed="callback = ''; pending = undefined">
      <el-form label-position="top">
        <p v-if="selected" class="dim">当前待办：{{ selected }}。请在供应商页面核对实际登录账号，完成后手动标记。</p>
        <el-form-item v-if="authPool?.provider === 'workbuddy' && !pending" label="站点">
          <el-select v-model="realm" aria-label="WorkBuddy 站点"><el-option value="cn" label="中国站" /><el-option value="global" label="国际站" /></el-select>
        </el-form-item>
        <template v-if="pending">
          <el-link :href="pending.url" target="_blank" rel="noopener noreferrer" type="primary">在浏览器打开授权页面</el-link>
          <el-form-item v-if="authPool?.provider === 'codex_subscription'" label="授权回调地址">
            <el-input v-model="callback" aria-label="授权回调地址" placeholder="http://localhost:1455/auth/callback?..." autocomplete="off" />
          </el-form-item>
          <p v-else class="dim">在浏览器完成登录后，点击确认授权。</p>
        </template>
      </el-form>
      <template #footer>
        <el-button :disabled="saving" @click="authDialog = false">取消</el-button>
        <el-button v-if="!pending" type="primary" :loading="saving" @click="startAuthorization">生成授权链接</el-button>
        <el-button v-else type="primary" :loading="saving" @click="confirmAuthorization">确认授权</el-button>
      </template>
    </el-dialog>
  </section>
</template>

<style scoped>
.paste-names { width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid var(--el-border-color); border-radius: 6px; color: inherit; background: var(--el-bg-color); }
.subscription-fields { width: 100%; display: grid; gap: 8px; justify-items: start; }
.subscription-row { width: 100%; display: grid; grid-template-columns: 1fr 1fr auto; gap: 6px; }
@media (max-width: 480px) {
  .subscription-row { grid-template-columns: 1fr auto; }
  .subscription-row :first-child { grid-column: 1 / -1; }
}
</style>

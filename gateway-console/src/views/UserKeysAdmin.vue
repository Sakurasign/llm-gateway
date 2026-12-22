<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Refresh, Search } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, type ManagedUserKey } from '../api/client'

const rows = ref<ManagedUserKey[]>([])
const loading = ref(false)
const error = ref('')
const search = ref('')
const filtered = computed(() => rows.value.filter(row => [row.name, row.owner, row.prefix, row.group_name]
  .some(value => value.toLowerCase().includes(search.value.trim().toLowerCase()))))

async function load() {
  loading.value = true
  error.value = ''
  try { rows.value = (await api.managedUserKeys()).data }
  catch (e) { error.value = (e as Error).message }
  finally { loading.value = false }
}

async function revoke(key: ManagedUserKey) {
  try { await ElMessageBox.confirm(`删除「${key.name}」后，该密钥将永久移除，使用此密钥的请求将被拒绝。`, '删除密钥', { type: 'warning' }) }
  catch { return }
  try { await api.revokeManagedUserKey(key.id); ElMessage.success('密钥已删除'); await load() }
  catch (e) { ElMessage.error((e as Error).message) }
}

onMounted(load)
</script>

<template>
  <section class="workspace-page">
    <div class="page-heading"><div><h1>全站密钥</h1><p>用户在「我的密钥」中自行创建密钥。</p></div><el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button></div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" class="page-error" />
    <section class="console-card">
      <div class="console-toolbar"><el-input v-model="search" :prefix-icon="Search" clearable placeholder="搜索名称、用户名、前缀或分组" aria-label="搜索全站密钥" /></div>
      <el-table :data="filtered" v-loading="loading" empty-text="没有符合条件的密钥">
        <el-table-column prop="name" label="密钥名称" min-width="140" />
        <el-table-column prop="owner" label="用户" min-width="125" />
        <el-table-column prop="prefix" label="前缀" min-width="125" />
        <el-table-column prop="group_name" label="分组" min-width="125" />
        <el-table-column label="状态" width="94"><template #default="{ row }"><el-tag :type="row.revoked || row.expired ? 'info' : 'success'">{{ row.revoked ? '已撤销' : row.expired ? '已过期' : '有效' }}</el-tag></template></el-table-column>
        <el-table-column label="操作" width="86"><template #default="{ row }"><el-button type="danger" link @click="revoke(row)">删除</el-button></template></el-table-column>
      </el-table>
    </section>
  </section>
</template>

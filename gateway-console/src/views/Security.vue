<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { clearSession, portal } from '../api/client'

const status = ref<Awaited<ReturnType<typeof portal.mfa>>>()
const setup = ref<Awaited<ReturnType<typeof portal.startMfa>>>()
const codes = ref<string[]>([])
const password = ref('')
const code = ref('')
const busy = ref(false)
const error = ref('')

onMounted(async () => {
  try { status.value = await portal.mfa() }
  catch (e) { error.value = (e as Error).message }
})
async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!setup.value) setup.value = await portal.startMfa(password.value, code.value.trim())
    else {
      codes.value = (await portal.confirmMfa(code.value.trim())).codes
      setup.value = undefined
    }
  } catch (e) { error.value = (e as Error).message }
  finally { password.value = ''; code.value = ''; busy.value = false }
}
</script>

<template>
  <section class="workspace-page">
    <div class="page-heading"><div><h1>两步验证</h1><p>仅保护你的 Sakura 网关登录，不会更改第三方账号。</p></div></div>
    <section class="console-card security-card">
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
      <template v-if="codes.length">
        <h2>验证器已生效</h2>
        <p>所有旧会话和旧恢复码已失效。请离线保存下面的一次性恢复码，离开页面后不再显示。</p>
        <pre>{{ codes.join('\n') }}</pre>
        <el-button type="primary" @click="codes = []; clearSession()">已保存，重新登录</el-button>
      </template>
      <el-form v-else-if="status" label-position="top" @submit.prevent="submit">
        <template v-if="!setup">
          <h2>{{ status.enabled ? '已绑定验证器' : '尚未开启两步验证' }}</h2>
          <p v-if="status.enabled">剩余 {{ status.remaining }} 个恢复码。旧验证器在换绑确认前仍可使用。</p>
          <el-form-item label="网关密码"><el-input v-model="password" aria-label="网关密码" type="password" autocomplete="current-password" /></el-form-item>
          <el-form-item v-if="status.enabled" label="当前验证器的验证码">
            <el-input v-model="code" aria-label="当前验证码" autocomplete="one-time-code" maxlength="6" />
            <small>请使用未用过的新码。使用恢复码登录后的 10 分钟内可以留空。</small>
          </el-form-item>
        </template>
        <template v-else>
          <h2>添加到验证器</h2>
          <p>使用验证器扫码或手动输入下方密钥，5 分钟内完成验证。请勿分享二维码和密钥。</p>
          <img :src="setup.qr" width="220" height="220" alt="Sakura 验证器绑定二维码" />
          <pre>{{ setup.secret }}</pre>
          <el-form-item label="新验证器的 6 位验证码"><el-input v-model="code" aria-label="新验证码" autocomplete="one-time-code" maxlength="6" /></el-form-item>
        </template>
        <el-button v-if="setup" :disabled="busy" @click="setup = undefined; code = ''; error = ''">取消</el-button>
        <el-button native-type="submit" type="primary" :loading="busy" :disabled="setup ? code.length !== 6 : !password">{{ setup ? '确认绑定并退出所有会话' : status.enabled ? '更换验证器' : '绑定验证器' }}</el-button>
      </el-form>
    </section>
  </section>
</template>

<style scoped>
.security-card { max-width: 560px; padding: 24px; box-sizing: border-box; }
p, small { color: var(--el-text-color-secondary); line-height: 1.65; }
pre { font-size: 14px; padding: 12px; background: var(--el-fill-color-light); border-radius: 8px; white-space: pre-wrap; overflow-wrap: anywhere; line-height: 1.8; }
img { display: block; margin: auto; max-width: 100%; height: auto; }
</style>

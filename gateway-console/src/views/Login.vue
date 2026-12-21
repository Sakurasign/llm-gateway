<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { User, Lock, Moon, Sunny } from '@element-plus/icons-vue'
import { signIn } from '../api/client'
import { useTheme } from '../composables/useTheme'
import SakuraMark from '../components/SakuraMark.vue'

const { isDark, toggle } = useTheme()
const router = useRouter()
const username = ref('')
const password = ref('')
const error = ref('')
const loading = ref(false)

async function submit(): Promise<void> {
  if (loading.value || !username.value.trim() || !password.value) return
  error.value = ''
  loading.value = true
  try {
    await signIn(username.value.trim(), password.value, '')
    await router.replace('/portal/dashboard')
  } catch (e) {
    const message = (e as Error).message
    error.value = message === 'UNAUTHORIZED' ? '用户名或密码错误' : message
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="auth-panel">
    <div class="auth-brand">
      <SakuraMark />
      <strong>Sakura Gateway</strong>
      <small>多渠道 API 聚合与账号调度控制台</small>
    </div>
    <el-form class="login-box" @submit.prevent="submit">
      <h1>欢迎回来</h1>
      <el-form-item label="用户名" label-position="top">
        <el-input v-model="username" :prefix-icon="User" aria-label="用户名" placeholder="请输入用户名" autocomplete="username" size="large" />
      </el-form-item>
      <el-form-item label="密码" label-position="top">
        <el-input v-model="password" :prefix-icon="Lock" aria-label="密码" type="password" placeholder="请输入密码" autocomplete="current-password" show-password size="large" />
      </el-form-item>
      <div v-if="error" class="err-text" role="alert">{{ error }}</div>
      <el-button type="primary" native-type="submit" size="large" :loading="loading" class="auth-submit">登录</el-button>
    </el-form>
    <div class="auth-footer">
      <el-button :icon="isDark ? Sunny : Moon" text circle :aria-label="isDark ? '浅色模式' : '深色模式'" @click="toggle" />
    </div>
  </div>
</template>

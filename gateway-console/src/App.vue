<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ArrowDown, Avatar, Coin, Connection, DataAnalysis, DataBoard, Grid, Key, Menu, Moon, SetUp, Sunny, Switch, SwitchButton, User } from '@element-plus/icons-vue'
import { canManage, canReconcile, clearSession, consoleSession } from './api/client'
import { useTheme } from './composables/useTheme'
import SakuraMark from './components/SakuraMark.vue'

const route = useRoute()
const router = useRouter()
const { isDark, toggle } = useTheme()
const mobileOpen = ref(false)
const portal = computed(() => Boolean(route.meta.portal))
const role = computed(() => consoleSession.value?.role === 'SUPER_ADMIN' ? '超级管理员' : canManage.value ? '管理员' : '普通用户')
const sessionName = computed(() => consoleSession.value?.username || role.value)
const adminNavigation = [
  { label: '管理', links: [
    { path: '/dashboard', label: '管理概览', icon: DataBoard },
    { path: '/users', label: '用户管理', icon: User },
    { path: '/groups', label: '分组管理', icon: Grid },
    { path: '/accounts', label: '账号管理', icon: Avatar },
    { path: '/channels', label: '渠道管理', icon: Connection },
    { path: '/models', label: '模型映射', icon: SetUp },
    { path: '/pricing', label: '模型定价', icon: Coin },
    { path: '/logs', label: '全站使用记录', icon: DataAnalysis },
    { path: '/reconciliation', label: '账务对账', icon: Coin }
  ] },
  { label: '网关工具', links: [
    { path: '/codex-tools', label: 'GPT 账号工具', icon: Key },
    { path: '/gpt-2fa', label: 'GPT 2FA 管理', icon: Key },
    { path: '/account-switch', label: 'Codex 切号', icon: Switch },
    { path: '/ips', label: 'IP 管理', icon: SetUp }
  ] }
]
const userNavigation = [{ label: '工作台', links: [
  { path: '/portal/dashboard', label: '仪表盘', icon: DataBoard },
  { path: '/portal/keys', label: 'API 密钥', icon: Key },
  { path: '/portal/usage', label: '使用记录', icon: DataAnalysis },
  { path: '/portal/security', label: '两步验证', icon: Key }
] }]
const userLinks = computed(() => userNavigation.map(group => ({ ...group,
  links: group.links.filter(link => link.path !== '/portal/security' || consoleSession.value?.portal_mfa)
})))
const navigation = computed(() => canManage.value ? [...userLinks.value, ...adminNavigation.map(group => ({
  ...group, links: group.links.filter(link => link.path !== '/reconciliation' || canReconcile.value)
}))] : userLinks.value)
const keyPage = computed(() => route.path === '/keys' || route.path === '/portal/keys')
const activePath = computed(() => keyPage.value ? '/portal/keys' : route.path)
const active = computed(() => navigation.value.flatMap(group => group.links).find(link => link.path === activePath.value))
watch(() => route.path, () => { mobileOpen.value = false })
watch([() => Boolean(consoleSession.value), canManage], ([signedIn, administrator]) => {
  if (route.meta.public || !route.matched.length) return
  if (!signedIn) void router.replace('/login')
  else if (!administrator && !route.meta.portal) void router.replace('/portal/dashboard')
})

function logout() { clearSession() }
</script>

<template>
  <div v-if="route.meta.public" class="login-wrap console-login"><router-view :key="route.path" /></div>
  <div v-else class="layout console-shell" @keyup.esc="mobileOpen = false">
    <button v-if="mobileOpen" type="button" class="console-overlay" aria-label="关闭导航" @click="mobileOpen = false" />
    <aside id="console-navigation" class="sidebar console-sidebar" :class="{ 'mobile-open': mobileOpen }">
      <router-link to="/portal/dashboard" class="brand" aria-label="Sakura Gateway 仪表盘">
        <SakuraMark />
        <span>Sakura Gateway<small>控制台</small></span>
      </router-link>
      <nav aria-label="控制台导航" class="sidebar-nav">
        <div v-for="group in navigation" :key="group.label" class="nav-group">
          <div class="nav-label">{{ group.label }}</div>
          <router-link v-for="link in group.links" :key="link.path" :to="link.path" class="nav-item"
            :class="{ 'router-link-active': link.path === activePath }" :aria-current="link.path === activePath ? 'page' : undefined">
            <el-icon><component :is="link.icon" /></el-icon><span>{{ link.label }}</span>
          </router-link>
        </div>
      </nav>
    </aside>
    <div class="workbench">
      <header class="topbar console-topbar">
        <el-button class="console-menu-button" :icon="Menu" text aria-label="导航菜单" aria-controls="console-navigation" :aria-expanded="mobileOpen" @click="mobileOpen = !mobileOpen" />
        <span class="console-crumb">{{ portal || keyPage ? '工作台' : '管理' }}</span><span class="crumb" aria-hidden="true">/</span><strong>{{ active?.label }}</strong>
        <div class="console-header-actions">
          <el-button :icon="isDark ? Sunny : Moon" text circle :aria-label="isDark ? '浅色模式' : '深色模式'" @click="toggle" />
          <el-dropdown trigger="click">
            <button type="button" class="console-user" aria-label="账号菜单">
              <span class="console-avatar">{{ sessionName.slice(0, 1).toUpperCase() }}</span>
              <span class="console-identity"><strong>{{ sessionName }}</strong><small v-if="sessionName !== role">{{ role }}</small></span>
              <el-icon><ArrowDown /></el-icon>
            </button>
            <template #dropdown>
              <el-dropdown-menu><el-dropdown-item :icon="SwitchButton" @click="logout">退出登录</el-dropdown-item></el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>
      <main class="main">
        <nav v-if="canManage && keyPage" aria-label="密钥范围" style="margin-bottom: 16px">
          <el-button-group>
            <el-button :type="portal ? 'primary' : 'default'" :aria-pressed="portal" @click="router.push('/portal/keys')">我的密钥</el-button>
            <el-button :type="portal ? 'default' : 'primary'" :aria-pressed="!portal" @click="router.push('/keys')">全站密钥</el-button>
          </el-button-group>
        </nav>
        <router-view />
      </main>
    </div>
  </div>
</template>

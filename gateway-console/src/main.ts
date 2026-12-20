import { createApp } from 'vue'
import { createRouter, createWebHashHistory, type RouteRecordRaw } from 'vue-router'
import { createPinia } from 'pinia'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import 'element-plus/theme-chalk/dark/css-vars.css'
import zhCn from 'element-plus/es/locale/lang/zh-cn'

import App from './App.vue'
import './style.css'
import './console-polish.css'

import Login from './views/Login.vue'
import Dashboard from './views/Dashboard.vue'
import Groups from './views/Groups.vue'
import IpManagement from './views/IpManagement.vue'
import Accounts from './views/Accounts.vue'
import Channels from './views/Channels.vue'
import Portal from './views/Portal.vue'
import Users from './views/Users.vue'
import AccountSwitch from './views/AccountSwitch.vue'
import Models from './views/Models.vue'
import Pricing from './views/Pricing.vue'
import Logs from './views/Logs.vue'
import Keys from './views/Keys.vue'
import { canManage, canReconcile, consoleSession, getToken, refreshSession } from './api/client'

const routes: RouteRecordRaw[] = [
  { path: '/login', component: Login, meta: { public: true } },
  { path: '/', redirect: '/portal/dashboard' },
  { path: '/dashboard', component: Dashboard },
  { path: '/channels', component: Channels },
  { path: '/users', component: Users },
  { path: '/portal/login', redirect: '/login' },
  { path: '/portal', redirect: '/portal/dashboard' },
  { path: '/portal/dashboard', name: 'portal-dashboard', component: Portal, meta: { portal: true } },
  { path: '/portal/security', component: () => import('./views/Security.vue'), meta: { portal: true } },
  { path: '/portal/keys', name: 'portal-keys', component: Portal, meta: { portal: true } },
  { path: '/portal/usage', name: 'portal-usage', component: Portal, meta: { portal: true } },
  { path: '/groups', component: Groups },
  { path: '/subscription-groups', redirect: '/groups' },
  { path: '/ips', component: IpManagement },
  { path: '/accounts', component: Accounts },
  { path: '/account-switch', component: AccountSwitch },
  { path: '/codex-tools', component: () => import('./views/CodexTools.vue') },
  { path: '/gpt-2fa', component: () => import('./views/GptMfaManager.vue') },
  { path: '/models', component: Models },
  { path: '/pricing', component: Pricing },
  { path: '/logs', component: Logs },
  { path: '/reconciliation', component: () => import('./views/Reconciliation.vue'), meta: { reconciliation: true } },
  { path: '/keys', component: Keys },
  { path: '/playground', redirect: '/dashboard' }
]

const router = createRouter({
  history: createWebHashHistory(),
  routes
})

router.beforeEach(async (to) => {
  if (to.meta.public) return true
  if (!getToken()) return '/login'
  try { await refreshSession() } catch { if (!consoleSession.value) return '/login' }
  if (!consoleSession.value) return '/login'
  if (to.meta.reconciliation && !canReconcile.value) return '/portal/dashboard'
  return to.meta.portal || canManage.value ? true : '/portal/dashboard'
})

const app = createApp(App)
app.use(createPinia())
app.use(router)
app.use(ElementPlus, { locale: zhCn })
app.mount('#app')

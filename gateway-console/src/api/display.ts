import type { AccountRoutingMode } from './types'

export const accountRoutingModes: Record<AccountRoutingMode, { label: string; hint: string }> = {
  ORDER: { label: '按顺序', hint: '首选账号置顶，之后依次尝试备用账号。' },
  SMART: { label: '智能', hint: '同一会话优先使用上次成功的账号。新会话参考 Codex 额度重置时间，缺少额度数据时按账号顺序尝试。' },
  ROTATE: { label: '轮转', hint: '每个请求轮换起始账号，遇到不可用账号时继续尝试。' }
}

export const parseIps = (value: string) => [...new Set(value.split(/[\s,，]+/).filter(Boolean))]

const formatter = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'short', hourCycle: 'h23' })
export function displayTime(seconds?: number | null, empty = '—') {
  return seconds ? formatter.format(seconds * 1000) : empty
}

const workBuddyModelNames: Record<string, string> = {
  'auto': 'WorkBuddy 自动选型',
  'deepseek-flash': 'DeepSeek-V4.1-Flash',
  'deepseek-v4.1-flash': 'DeepSeek-V4.1-Flash',
  'deepseek-v4-pro': 'DeepSeek-V4-Pro',
  'glm-5.2': 'GLM-5.2',
  'glm-5.3': 'GLM-5.3',
  'glm-5.3-flash': 'GLM-5.3-Flash',
  'hy4flash': '腾讯混元 Hy4 Flash',
  'hy4flash-free': '腾讯混元 Hy4 Flash（免费）',
  'hy4std': '腾讯混元 Hy4 Standard',
  'kimi-k2.8-preview': 'Kimi K2.8 Preview',
  'kimi-k3-1': 'Kimi K3.1',
  'kimi-k3.1-pro': 'Kimi K3.1 Pro',
  'mimo-v2.6-pro': 'MiMo-V2.6-Pro',
  'minimax-m3.1-flash': 'MiniMax-M3.1-Flash',
  'step-5-preview': 'Step 5 Preview'
}

export function displayModelName(model: string, provider?: string) {
  if (provider !== 'WORKBUDDY') return model
  const id = model.toLowerCase().replace(/^(cn|global):/, '')
  return Object.hasOwn(workBuddyModelNames, id) ? workBuddyModelNames[id] : model
}

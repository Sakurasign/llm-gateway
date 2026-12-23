import { computed, shallowRef } from 'vue'
import type { AccountProxy, AccountProxyInput,
  ChannelInfo,
  CodexAccountStatus,
  CodexDesktopAccount,
  CodexWakeupInput,
  CodexWakeupOverview,
  AccountUsageStats,
  ChannelPayload,
  RoutePayload,
  UpstreamAccount,
  AccountMapping,
  AccountGroup,
  AccountGroupInput,
  AccountOptions,
  GatewayKey,
  GatewayKeyInput,
  LoginResponse,
  LogQuery,
  PromptVersion,
  RelayLogPage,
  SavePromptPayload,
  StatsOverview,
  TimeseriesPoint,
  ChannelStat,
  ModelStat,
  VirtualModelInfo
} from './types'

const TOKEN_KEY = 'gw_console_token'

export interface ConsoleSession {
  username: string
  role: 'USER' | 'ADMIN' | 'SUPER_ADMIN'
  reconciliation?: boolean
  subscription_pools?: boolean
  portal_mfa?: boolean
  browser_headless_only?: boolean
}

export const consoleSession = shallowRef<ConsoleSession | null>(null)
export const canManage = computed(() => consoleSession.value?.role === 'ADMIN' || consoleSession.value?.role === 'SUPER_ADMIN')
export const canReconcile = computed(() => consoleSession.value?.role === 'SUPER_ADMIN' && consoleSession.value.reconciliation === true)
export const getToken = () => sessionStorage.getItem(TOKEN_KEY) ?? ''

export function clearSession(): void {
  sessionStorage.removeItem(TOKEN_KEY)
  consoleSession.value = null
}

export async function signIn(username: string, password: string, code: string): Promise<void> {
  const result = await request<LoginResponse>('/portal/api/v1/login', body('POST', { username, password, code }))
  sessionStorage.setItem(TOKEN_KEY, result.token)
  consoleSession.value = { username: result.username, role: result.role }
}

export async function refreshSession(): Promise<void> {
  const token = getToken()
  if (!token) return
  const result = await request<ConsoleSession>('/portal/api/v1/session')
  if (token === getToken()) consoleSession.value = result
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

/** 统一的请求封装。401 时清 token 并抛出可识别的错误。 */
async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) ?? {})
  }
  const token = getToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  const res = await fetch(path, { ...options, headers })
  if (res.status === 401) {
    if (token && token === getToken()) clearSession()
    throw new ApiError('UNAUTHORIZED', 401)
  }
  if (res.status === 403 && canManage.value && path.startsWith('/admin/')) void refreshSession().catch(() => {})
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    const message = body.message || body.detail || body.error?.message || (res.status === 409 ? '配置冲突，请刷新后重试。' : `请求失败（${res.status}）`)
    throw new ApiError(message, res.status)
  }
  return (await res.json()) as T
}

interface DataList<T> {
  data: T[]
}

const body = (method: string, input?: unknown): RequestInit => ({ method, body: input === undefined ? undefined : JSON.stringify(input) })
type VersionedList<T> = DataList<T> & { version: number }

export interface PortalKey {
  id: number
  name: string
  group_id?: number
  prefix: string
  status: number
  expires_at: number | null
  managed: boolean
  group_name: string | null
  platform?: string | null
}

export interface PortalUsage {
  summary: { requests: number; input_tokens: number; output_tokens: number; cost_micro: number }
  data: { request_id: string; virtual_model: string; input_tokens: number; output_tokens: number;
    cost_micro: number; status_code: number; created_at: string; created_at_epoch: number; key_name: string }[]
  daily: { day: string; requests: number }[]
  size: number
}

export const portal = {
  mfa: () => request<{ enabled: boolean; remaining: number }>('/portal/api/v1/mfa'),
  startMfa: (password: string, code: string) => request<{ secret: string; qr: string }>('/portal/api/v1/mfa/start', body('POST', { password, code })),
  confirmMfa: (code: string) => request<{ codes: string[] }>('/portal/api/v1/mfa/confirm', body('POST', { code })),
  balance: () => request<{ balance_micro: number }>('/portal/api/v1/balance'),
  keys: () => request<DataList<PortalKey>>('/portal/api/v1/keys'),
  groups: () => request<DataList<{ id: number; name: string }>>('/portal/api/v1/groups'),
  createKey: (name: string, groupId: number) => request<{ apiKey: string; models: string[] }>('/portal/api/v1/keys', body('POST', { name, groupId })),
  useKey: (id: number) => request<{ apiKey: string; models: string[]; platform?: string; group_name?: string }>(`/portal/api/v1/keys/${id}/use`),
  revokeKey: (id: number) => request<{ deleted: number }>(`/portal/api/v1/keys/${id}`, body('DELETE')),
  usage: (page: number, filters: { from?: string; to?: string; keyId?: number; trend?: boolean } = {}) => {
    const query = new URLSearchParams({ page: String(page) })
    if (filters.from) query.set('from', filters.from)
    if (filters.to) query.set('to', filters.to)
    if (filters.keyId != null) query.set('keyId', String(filters.keyId))
    if (filters.trend) query.set('trend', 'true')
    return request<PortalUsage>(`/portal/api/v1/usage?${query}`)
  }
}

export interface ManagedUser {
  id: number
  username: string
  role: ConsoleSession['role']
  created_at: number
  last_login_at: number | null
  active_keys: number
  balance_micro: number
  legacy_key_group_ids?: number[] | null
}

export interface ModelPrice {
  model: string
  upstream: string
  protocol: string
  source: 'MISSING' | 'OFFICIAL' | 'FREE'
  sourceUrl: string | null
  tiers: { inputTokensLte: number | null; inputPerMillion: number; outputPerMillion: number;
    cacheReadPerMillion: number; cacheWritePerMillion: number }[]
}

export interface UserImportResult {
  imported: number
  issues: { line: number; message: string }[]
}

export interface PendingReconciliation {
  request_id: string
  user_id: number
  channel_id: number | null
  upstream_request_id: string
  upstream_model: string
  reason: string
  http_status: number
  reserved_micro: number
  observed_cost_micro: number | null
  created_at: string
}

export interface SubscriptionPool {
  id: number
  name: string
  provider: 'codex_subscription' | 'workbuddy'
  enabled: boolean
  account_count: number
  active_count: number
  models: { model: string; upstreamModel: string }[]
}

export interface ManagedUserKey {
  id: number
  name: string
  owner: string
  prefix: string
  group_name: string
  revoked: boolean
  expired: boolean
}

export type CodexJobMode = 'extract' | 'rotate_2fa' | 'rotate_and_extract'

export interface CodexAccountResult {
  email: string
  status: 'pending' | 'running' | 'waiting_human' | 'waiting_email_code' | 'success' | 'failed' | 'cancelled'
  step: string
  progress?: number
  message?: string
  chatgpt_account_id?: string
  chatgpt_user_id?: string
  plan_type?: string
  expires_at?: number
  imported_to_pool?: boolean
  refresh_token?: string
  cpa_filename?: string
  cpa_json?: string
  new_totp_secret?: string
  new_totp_code?: string
  new_totp_remaining?: number
  otpauth_uri?: string
  qr_data_url?: string
  recovery_code?: string
  vault_saved?: boolean
  vault_error?: string
}

export interface CodexJobSnapshot {
  id: string
  mode: CodexJobMode
  status: 'running' | 'waiting_human' | 'waiting_email_code' | 'completed' | 'failed' | 'cancelled'
  progress?: number
  prompt?: string
  created_at: string
  updated_at: string
  total: number
  succeeded: number
  failed: number
  results: CodexAccountResult[]
  logs: { at: string; account?: string; message: string }[]
  sub2api_json?: string
  cockpit_json?: string
  auth_json?: string
  cpa_json?: string
  extracted_count: number
  has_active_session?: boolean
  has_live_session?: boolean
}

export interface CodexIntegrationsConfig {
  mail: {
    base_url: string
    has_admin_key: boolean
    auto_mail_domains: string[]
    enabled: boolean
  }
  cpa: {
    base_url: string
    has_management_key: boolean
    enabled: boolean
  }
  sub2api: {
    base_url: string
    admin_email: string
    has_admin_password: boolean
    enabled: boolean
  }
  cockpit: {
    base_url: string
    has_api_key: boolean
    include_sensitive: boolean
    enabled: boolean
  }
  sms?: {
    base_url: string
    has_api_key: boolean
    country: string
    enabled: boolean
  }
}

export interface CodexSMSBalanceInfo {
  ok: boolean
  mode: 'openapi' | 'web_card' | string
  quota?: number
  used?: number
  remaining?: number
  concurrency_limit?: number
  active_count?: number
  allocating_count?: number
  phone?: string
  status?: string
  message?: string
}

export interface CodexConvertResult {
  source_format: 'sub2api' | 'cockpit' | 'cpa' | 'auth_json' | string
  target_format: 'sub2api' | 'cockpit' | 'cpa' | 'auth_json'
  count: number
  filename: string
  json: string
  files?: { email: string; filename: string; json: string }[]
}

export interface CodexUploadResult {
  ok: boolean
  success: number
  failed: number
  details: { email: string; status: 'ok' | 'error'; error?: string }[]
}

export interface CodexTOTPPreview {
  secret: string
  code: string
  remaining_seconds: number
  otpauth_uri: string
  qr_data_url: string
}

export interface GPTVaultAccount {
  id: number
  email: string
  note: string
  has_2fa: boolean
  has_password: boolean
  has_recovery: boolean
  totp_secret: string
  current_code: string
  remaining_seconds: number
  last_rotated_at: string | null
  updated_at: string
}

export interface GPTVaultSecret {
  id: number
  email: string
  totp_secret: string
  recovery_code: string
  code?: string
  remaining_seconds: number
  otpauth_uri?: string
  qr_data_url?: string
}

export interface Sub2ProxyQualityItem {
  target: string
  status: 'pass' | 'warn' | 'fail' | 'challenge' | string
  http_status?: number
  latency_ms?: number
  message?: string
  cf_ray?: string
}

export interface Sub2ProxyQualityResult {
  proxy_id: number
  score: number
  grade: string
  summary: string
  status: string
  exit_ip?: string
  country?: string
  country_code?: string
  region?: string
  city?: string
  base_latency_ms?: number
  passed_count: number
  warn_count: number
  failed_count: number
  challenge_count: number
  checked_at: number
  items: Sub2ProxyQualityItem[]
}

export interface Sub2ProxyTestResult {
  success: boolean
  message: string
  latency_ms?: number
  ip_address?: string
  city?: string
  region?: string
  country?: string
  country_code?: string
  upstreamStatus?: number
}

export interface Sub2ProxyItem {
  id: number
  name: string
  protocol: 'http' | 'https' | 'socks5' | 'socks5h' | string
  host: string
  port: number
  username: string | null
  hasPassword: boolean
  status: 'active' | 'inactive' | string
  accounts: number
  account_count: number
  expires_at?: string | null
  expires_at_unix?: number | null
  fallback_mode: 'none' | 'proxy' | 'direct' | string
  backup_proxy_id?: number | null
  expiry_warn_days: number
  ip_address?: string
  country?: string
  country_code?: string
  region?: string
  city?: string
  latency_status?: 'success' | 'failed' | string
  latency_ms?: number | null
  latency_message?: string
  quality_status?: 'healthy' | 'warn' | 'challenge' | 'failed' | string
  quality_score?: number | null
  quality_grade?: string
  quality_summary?: string
  quality_checked?: number | null
  quality_items?: Sub2ProxyQualityItem[]
  has_node_config?: boolean
  subscription_id?: number | null
  source_tag?: string
  entry_ip?: string
  entry_dns?: string
  created_at: string
}

export interface ProxyCoreStatus {
  available: boolean
  binary_path?: string
  version?: string
  running: boolean
  active_listeners: number
  bridge_count: number
  install_hint?: string
}

export interface ParsedProxyPreviewNode {
  name: string
  protocol: string
  host: string
  port: number
  username?: string
  password?: string
  entry_ip?: string
  entry_dns?: string
  node_config?: Record<string, unknown>
  raw_uri?: string
  source_format?: string
  summary?: string
  needs_core: boolean
  duplicate: boolean
}

export interface ProxyParsePreviewResult {
  nodes: ParsedProxyPreviewNode[]
  total: number
  detected_format: string
  source_urls?: string[]
  suggested_name?: string
  warnings?: string[]
  skipped_lines: number
  dns_policy_count?: number
  pinned_entry_count?: number
  core_needed_count?: number
  core_status: ProxyCoreStatus
}

export interface ProxySubscriptionItem {
  id: number
  name: string
  url: string
  default_protocol: string
  custom_dns: string
  last_synced_at?: string | null
  last_status: string
  last_error: string
  node_count: number
  created_at: string
}

export interface Sub2ProxyAccountSummary {
  id: number
  name: string
  email: string
  platform: string
  type: string
  status: string
  notes: string
}

export interface Sub2AccountGroupBrief {
  id: number
  name: string
  platform: string
  provider: string
  rate_multiplier: number
}

export interface Sub2DiscoveredModel {
  id: string
  display_name?: string
  description?: string
  visibility?: string
  source?: string
}

export interface Sub2WindowBillingStats {
  requests: number
  tokens: number
  cost_micro: number
}

export interface Sub2AccountUsageWindow {
  five_hour_used_percent?: number | null
  five_hour_reset_at?: string | null
  five_hour_stats?: Sub2WindowBillingStats | null
  seven_day_used_percent?: number | null
  seven_day_reset_at?: string | null
  seven_day_stats?: Sub2WindowBillingStats | null
  updated_at?: string | null
  credits_balance?: string
  credits_unlimited?: boolean
  subscription_expires_at?: string | null
  subscription_expires_at_unix?: number | null
}

export interface Sub2ScheduledTestPlan {
  id: number
  account_id: number
  model_id: string
  cron_expression: string
  enabled: boolean
  max_results: number
  auto_recover: boolean
  last_run_at?: string | null
  last_status: string
  last_latency_ms: number
  last_message: string
  created_at: string
  updated_at: string
}

export interface Sub2ScheduledTestResult {
  id: number
  plan_id: number
  account_id: number
  model_id: string
  status: 'passed' | 'failed' | string
  latency_ms: number
  message: string
  recovered: boolean
  started_at: string
  finished_at: string
}

export interface Sub2AccountItem {
  id: number
  name: string
  email: string
  identity: string
  platform: string
  provider: string
  type: string
  plan_type: string
  status: 'active' | 'inactive' | 'error' | 'rate_limited' | 'expired' | string
  enabled: boolean
  schedulable: boolean
  concurrency: number
  current_concurrency: number
  priority: number
  rate_multiplier: number
  proxy_id: number | null
  proxy_name: string
  group_ids: number[]
  groups: Sub2AccountGroupBrief[]
  notes: string
  error_message: string
  rate_limit_reset_at: string | null
  expires_at: string
  expires_at_unix: number
  subscription_expires_at?: string | null
  subscription_expires_at_unix?: number | null
  last_used_at: string | null
  created_at: string
  refreshable: boolean
  today_stats: {
    requests: number
    tokens: number
    cost_micro: number
  }
  selected_models: string[]
  discovered_models: Sub2DiscoveredModel[]
  usage_window?: Sub2AccountUsageWindow | null
  scheduled_test_count: number
}

export interface Sub2GroupItem {
  id: number
  name: string
  description: string
  platform: string
  provider: string
  status: 'active' | 'inactive'
  enabled: boolean
  rate_multiplier: number
  is_exclusive: boolean
  sort_order: number
  routing_mode: 'ORDER' | 'SMART' | 'ROTATE'
  account_count: number
  active_account_count: number
  rate_limited_account_count: number
  concurrency_used: number
  concurrency_max: number
  key_count: number
  today_cost_micro: number
  yesterday_cost_micro: number
  total_cost_micro: number
  account_ids: number[]
  models_from_accounts?: boolean
  models: { model: string; upstreamModel: string }[]
}

export interface Sub2PaginatedResponse<T> {
  items: T[]
  data: T[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface Sub2AccountStatsDailyPoint {
  date: string
  requests: number
  tokens: number
  cost_micro: number
}

export interface Sub2AccountStatsModelBreakdown {
  model: string
  requests: number
  input_tokens: number
  output_tokens: number
  total_tokens: number
  cost_micro: number
  avg_duration_ms: number
}

export interface Sub2AccountStatsResponse {
  today: string
  summary: {
    requests: number
    input_tokens: number
    output_tokens: number
    total_tokens: number
    cost_micro: number
    actual_days_used?: number
    avg_daily_cost_micro?: number
    avg_daily_requests?: number
    today_requests?: number
    today_tokens?: number
    today_cost_micro?: number
    peak_cost_day?: Sub2AccountStatsDailyPoint
    peak_requests_day?: Sub2AccountStatsDailyPoint
  }
  daily_trend?: Sub2AccountStatsDailyPoint[]
  models?: Sub2AccountStatsModelBreakdown[]
  rows: {
    day: string
    model: string
    requests: number
    inputTokens: number
    outputTokens: number
    costMicro: number
    durationMs: number
    timedRequests: number
  }[]
}

export const api = {
  managedUserKeys: () => request<{ data: ManagedUserKey[] }>('/admin/api/v1/keys'),
  revokeManagedUserKey: (id: number) => request(`/admin/api/v1/keys/${id}`, body('DELETE')),
  subscriptionAccounts: () => request<DataList<{ id: number; provider: string; groups: string[]; status: string; expires_at: string }>>('/admin/api/v1/subscription-accounts'),
  listSub2Accounts: (params: {
    page?: number
    page_size?: number
    search?: string
    platform?: string
    type?: string
    status?: string
    group?: string
    proxy_id?: string
    sort_by?: string
    sort_order?: 'asc' | 'desc'
  } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
    })
    return request<Sub2PaginatedResponse<Sub2AccountItem>>(`/admin/api/v1/accounts?${q.toString()}`)
  },
  getSub2Account: (id: number) => request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}`),
  updateSub2Account: (id: number, payload: {
    name?: string
    notes?: string
    status?: 'active' | 'inactive'
    enabled?: boolean
    schedulable?: boolean
    priority?: number
    concurrency?: number
    rate_multiplier?: number
    proxy_id?: number | null
    group_ids?: number[]
    selected_models?: string[]
  }) => request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}`, body('PUT', payload)),
  deleteSub2Account: (id: number) => request<{ deleted: number; message: string }>(`/admin/api/v1/accounts/${id}`, body('DELETE')),
  setSub2AccountSchedulable: (id: number, schedulable: boolean) =>
    request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}/schedulable`, body('POST', { schedulable })),
  refreshSub2Account: (id: number) => request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}/refresh`, body('POST')),
  refreshSub2AccountUsage: (id: number) =>
    request<{ account?: Sub2AccountItem; usage_window: Sub2AccountUsageWindow }>(`/admin/api/v1/accounts/${id}/usage/refresh`, body('POST')),
  fetchSub2AccountModels: (id: number) =>
    request<{
      account_id: number
      source: 'upstream' | 'fallback' | 'catalog' | string
      warning?: string
      message: string
      models: Sub2DiscoveredModel[]
      selected_models: string[]
    }>(`/admin/api/v1/accounts/${id}/models/fetch`, body('POST')),
  updateSub2AccountModels: (id: number, selected_models: string[]) =>
    request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}/models`, body('PUT', { selected_models })),
  recoverSub2AccountState: (id: number) => request<Sub2AccountItem>(`/admin/api/v1/accounts/${id}/recover-state`, body('POST')),
  testSub2Account: (id: number, model_id?: string) =>
    request<{ success: boolean; latency_ms?: number; message: string }>(`/admin/api/v1/accounts/${id}/test`, body('POST', model_id ? { model_id } : {})),
  getSub2AccountStats: (id: number, days = 30) => request<Sub2AccountStatsResponse>(`/admin/api/v1/accounts/${id}/stats?days=${days}`),
  listAccountScheduledTests: (id: number) =>
    request<{ items: Sub2ScheduledTestPlan[] }>(`/admin/api/v1/accounts/${id}/scheduled-tests`),
  createAccountScheduledTest: (id: number, payload: {
    model_id: string
    cron_expression: string
    enabled?: boolean
    max_results?: number
    auto_recover?: boolean
  }) => request<Sub2ScheduledTestPlan>(`/admin/api/v1/accounts/${id}/scheduled-tests`, body('POST', payload)),
  updateAccountScheduledTest: (planId: number, payload: {
    model_id?: string
    cron_expression?: string
    enabled?: boolean
    max_results?: number
    auto_recover?: boolean
  }) => request<Sub2ScheduledTestPlan>(`/admin/api/v1/scheduled-tests/${planId}`, body('PUT', payload)),
  deleteAccountScheduledTest: (planId: number) =>
    request<{ deleted: number }>(`/admin/api/v1/scheduled-tests/${planId}`, body('DELETE')),
  runAccountScheduledTest: (planId: number) =>
    request<Sub2ScheduledTestResult>(`/admin/api/v1/scheduled-tests/${planId}/run`, body('POST')),
  listAccountScheduledTestResults: (planId: number, limit = 30) =>
    request<{ items: Sub2ScheduledTestResult[] }>(`/admin/api/v1/scheduled-tests/${planId}/results?limit=${limit}`),
  bulkUpdateSub2Accounts: (payload: {
    account_ids: number[]
    schedulable?: boolean
    status?: 'active' | 'inactive'
    enabled?: boolean
    priority?: number
    concurrency?: number
    rate_multiplier?: number
    proxy_id?: number | null
    clear_proxy?: boolean
    group_ids?: number[]
    update_groups?: boolean
    group_mode?: 'replace' | 'add'
  }) => request<{ success: number; failed: number }>('/admin/api/v1/accounts/bulk-update', body('POST', payload)),
  bulkActionSub2Accounts: (accountIds: number[], action: 'delete' | 'reset_status' | 'refresh_token' | 'refresh_usage' | 'enable_schedulable' | 'disable_schedulable' | 'enable' | 'disable') =>
    request<{ success: number; failed: number }>('/admin/api/v1/accounts/bulk-action', body('POST', { account_ids: accountIds, action })),
  importSub2AccountsData: (payload: {
    raw_json: string
    platform?: string
    group_ids?: number[]
    replace?: boolean
    proxy_id?: number | null
    concurrency?: number
    priority?: number
    rate_multiplier?: number
  }) => request<{ imported: number; ids: number[]; format: string; platform: string }>('/admin/api/v1/accounts/data/import', body('POST', payload)),
  startSub2AccountOAuth: (payload: { platform?: string; realm?: string; account_id?: number }) =>
    request<{ url: string; state: string; provider: string; platform: string }>('/admin/api/v1/accounts/oauth/start', body('POST', payload)),
  confirmSub2AccountOAuth: (payload: {
    state: string
    callback?: string
    account_id?: number
    name?: string
    notes?: string
    proxy_id?: number | null
    concurrency?: number
    priority?: number
    rate_multiplier?: number
    group_ids?: number[]
  }) => request<Sub2AccountItem>('/admin/api/v1/accounts/oauth/confirm', body('POST', payload)),
  listSub2Groups: (params: {
    page?: number
    page_size?: number
    search?: string
    platform?: string
    status?: string
    is_exclusive?: string
    sort_by?: string
    sort_order?: 'asc' | 'desc'
  } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
    })
    return request<Sub2PaginatedResponse<Sub2GroupItem>>(`/admin/api/v1/groups?${q.toString()}`)
  },
  listAllSub2Groups: (includeInactive = true, platform = '') => {
    const q = new URLSearchParams()
    if (includeInactive) q.set('include_inactive', 'true')
    if (platform) q.set('platform', platform)
    return request<DataList<Sub2GroupItem>>(`/admin/api/v1/groups/all?${q.toString()}`)
  },
  createSub2Group: (payload: {
    name: string
    description?: string
    platform: string
    rate_multiplier?: number
    is_exclusive?: boolean
    sort_order?: number
    routing_mode?: 'ORDER' | 'SMART' | 'ROTATE'
    status?: 'active' | 'inactive'
    enabled?: boolean
    account_ids?: number[]
    copy_accounts_from_group_ids?: number[]
    models?: { model: string; upstreamModel: string }[]
  }) => request<Sub2GroupItem>('/admin/api/v1/groups', body('POST', payload)),
  updateSub2Group: (id: number, payload: {
    name?: string
    description?: string
    rate_multiplier?: number
    is_exclusive?: boolean
    sort_order?: number
    routing_mode?: 'ORDER' | 'SMART' | 'ROTATE'
    status?: 'active' | 'inactive'
    enabled?: boolean
    account_ids?: number[]
    models?: { model: string; upstreamModel: string }[]
  }) => request<Sub2GroupItem>(`/admin/api/v1/groups/${id}`, body('PUT', payload)),
  duplicateSub2Group: (id: number) => request<Sub2GroupItem>(`/admin/api/v1/groups/${id}/duplicate`, body('POST')),
  updateSub2GroupsSortOrder: (updates: { id: number; sort_order: number }[]) =>
    request<{ message: string }>('/admin/api/v1/groups/sort-order', body('PUT', { updates })),
  deleteSub2Group: (id: number) => request<{ deleted: number; message: string }>(`/admin/api/v1/groups/${id}`, body('DELETE')),
  subscriptionPools: () => request<{ data: SubscriptionPool[] }>('/admin/api/v1/subscription-pools'),
  createSubscriptionPool: (input: Pick<SubscriptionPool, 'name' | 'provider' | 'models'> & { accounts: unknown[] }) =>
    request<{ id: number }>('/admin/api/v1/subscription-pools', body('POST', input)),
  beginSubscriptionOAuth: (id: number, realm: string) =>
    request<{ url: string; state: string }>(`/admin/api/v1/subscription-pools/${id}/oauth/start`, body('POST', { realm })),
  confirmSubscriptionOAuth: (id: number, state: string, callback: string) =>
    request<{ authorized: boolean }>(`/admin/api/v1/subscription-pools/${id}/oauth/confirm`, body('POST', { state, callback })),
  setSubscriptionPoolEnabled: (id: number, enabled: boolean) =>
    request<{ id: number; enabled: boolean }>(`/admin/api/v1/subscription-pools/${id}/enabled`, body('PUT', { enabled })),
  importSubscriptionPoolCodex: (id: number, rawJson: string, replace = false) =>
    request<{ imported: number; format: string; replaced: boolean }>(`/admin/api/v1/subscription-pools/${id}/import${replace ? '?replace=true' : ''}`, { method: 'POST', body: rawJson }),
  createCodexJob: (input: {
    mode: CodexJobMode
    accounts?: { email: string; password: string; totp_secret?: string; note?: string }[]
    batch_text?: string
    proxy_id?: number
    proxy?: string
    headless?: boolean
    include_sensitive?: boolean
    keep_session?: boolean
    save_to_vault?: boolean
    auto_add_to_gateway?: boolean
    pool_group_id?: number
    sms_enabled?: boolean
    sms_api_key?: string
    sms_country?: string
    sms_base_url?: string
  }) => request<CodexJobSnapshot>('/admin/api/v1/codex-tools/jobs', body('POST', input)),
  listCodexJobs: () => request<{ data: CodexJobSnapshot[] }>('/admin/api/v1/codex-tools/jobs'),
  getCodexJob: (id: string) => request<CodexJobSnapshot>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}`),
  submitCodexJobInput: (id: string, code: string) =>
    request<{ accepted: boolean }>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/input`, body('POST', { code })),
  interactCodexJob: (id: string, input: { type: 'click' | 'wheel' | 'key'; x?: number; y?: number; delta_x?: number; delta_y?: number; key?: string; text?: string }) =>
    request<{ ok: boolean }>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/interact`, body('POST', input)),
  rotateCodexJobSession: (id: string) =>
    request<CodexJobSnapshot>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/rotate`, body('POST')),
  cancelCodexJob: (id: string) =>
    request<{ cancelled: boolean }>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/cancel`, body('POST')),
  clearCodexJob: (id: string) =>
    request<{ cleared: boolean }>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/clear`, body('POST')),
  previewCodexTOTP: (secret: string, email = '') =>
    request<CodexTOTPPreview>('/admin/api/v1/codex-tools/totp-preview', body('POST', { secret, email })),
  parseCodexAccounts: (text: string) =>
    request<{ accounts: { email: string; has_password: boolean; has_2fa: boolean; totp_secret: string }[]; skipped: number; issues: string[] }>(
      '/admin/api/v1/codex-tools/parse', body('POST', { text })),
  exportCodexAccounts: (format: 'sub2api' | 'cockpit' | 'cpa' | 'auth_json', accountIds: number[] = []) =>
    request<{ format: string; count: number; skipped?: number; json: string }>('/admin/api/v1/codex-tools/export', body('POST', { format, account_ids: accountIds })),
  convertCodexConfig: (rawJson: string, targetFormat: 'sub2api' | 'cockpit' | 'cpa' | 'auth_json', includeSensitive = false) =>
    request<CodexConvertResult>('/admin/api/v1/codex-tools/convert', body('POST', { raw_json: rawJson, target_format: targetFormat, include_sensitive: includeSensitive })),
  getCodexIntegrations: () =>
    request<CodexIntegrationsConfig>('/admin/api/v1/codex-tools/integrations'),
  saveCodexIntegrations: (input: {
    mail?: { base_url: string; admin_key?: string; clear_admin_key?: boolean; auto_mail_domains: string[]; enabled: boolean }
    cpa?: { base_url: string; management_key?: string; clear_management_key?: boolean; enabled: boolean }
    sub2api?: { base_url: string; admin_email: string; admin_password?: string; clear_admin_password?: boolean; enabled: boolean }
    cockpit?: { base_url: string; api_key?: string; clear_api_key?: boolean; include_sensitive: boolean; enabled: boolean }
    sms?: { base_url?: string; api_key?: string; clear_api_key?: boolean; country?: string; enabled: boolean }
  }) => request<CodexIntegrationsConfig>('/admin/api/v1/codex-tools/integrations', body('PUT', input)),
  testCodexSMSBalance: (input: { base_url?: string; api_key?: string; country?: string }) =>
    request<CodexSMSBalanceInfo>('/admin/api/v1/codex-tools/sms/balance', body('POST', input)),
  uploadCodexJob: (id: string, target: 'cpa' | 'sub2api' | 'cockpit', email = '') =>
    request<CodexUploadResult>(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(id)}/upload`, body('POST', { target, email })),
  uploadStoredCodexAccounts: (target: 'cpa' | 'sub2api' | 'cockpit', accountIds: number[] = []) =>
    request<CodexUploadResult>('/admin/api/v1/codex-tools/upload-stored', body('POST', { target, account_ids: accountIds })),
  gptVaultAccounts: () => request<{ data: GPTVaultAccount[]; remaining_seconds: number }>('/admin/api/v1/gpt-2fa/accounts'),
  saveGPTVaultAccounts: (input: { raw_text?: string; accounts?: { email: string; password?: string; totp_secret?: string; note?: string }[] }) =>
    request<{ saved: number; skipped: number; ids: number[] }>('/admin/api/v1/gpt-2fa/accounts', body('POST', input)),
  getGPTVaultSecret: (id: number) => request<GPTVaultSecret>(`/admin/api/v1/gpt-2fa/accounts/${id}/secret`),
  deleteGPTVaultAccount: (id: number) => request<{ deleted: boolean }>(`/admin/api/v1/gpt-2fa/accounts/${id}`, body('DELETE')),
  rotateGPTVaultAccount: (id: number, input: { password?: string; also_extract?: boolean; include_sensitive?: boolean; headless?: boolean; proxy_id?: number; proxy?: string; pool_group_id?: number; auto_add_to_gateway?: boolean } = {}) =>
    request<CodexJobSnapshot>(`/admin/api/v1/gpt-2fa/accounts/${id}/rotate`, body('POST', input)),
  extractGPTVaultAccount: (id: number, input: { include_sensitive?: boolean; headless?: boolean; keep_session?: boolean; proxy_id?: number; proxy?: string; pool_group_id?: number; auto_add_to_gateway?: boolean } = {}) =>
    request<CodexJobSnapshot>(`/admin/api/v1/gpt-2fa/accounts/${id}/extract`, body('POST', input)),
  pendingReconciliation: (offset: number) => request<{ data: PendingReconciliation[] }>(`/admin/api/v1/reconciliation?offset=${offset}`),
  reconcile: (id: string, payload: { action: 'settle' | 'refund'; evidence: string; cost_micro?: number; legacy_posting?: 'posted' | 'unposted' | 'uncharged' }) =>
    request<{ applied: boolean }>(`/admin/api/v1/reconciliation/${encodeURIComponent(id)}`, body('POST', payload)),
  importUsers: (text: string) => request<UserImportResult>('/admin/api/v1/users/import', body('POST', { text })),
  addCredit: (id: number, usd: number) => request<{ balance_micro: number }>(`/admin/api/v1/users/${id}/credit`, body('POST', { usd })),
  prices: () => request<DataList<ModelPrice>>('/admin/api/v1/pricing'),
  users: () => request<DataList<ManagedUser>>('/admin/api/v1/users'),
  createUser: (username: string, password: string) => request<{ username: string }>('/admin/api/v1/users', body('POST', { username, password })),
  setUserRole: (id: number, role: 'USER' | 'ADMIN') => request<{ role: 'USER' | 'ADMIN' }>(`/admin/api/v1/users/${id}/role`, body('PUT', { role })),
  setLegacyKeyGroups: (id: number, groupIds: number[]) =>
    request<{ groupIds: number[] }>(`/admin/api/v1/users/${id}/key-groups`, body('PUT', { groupIds })),

  overview: (): Promise<{ version: number; models: number; channels: number }> =>
    request('/admin/api/v1/overview'),

  channels: (): Promise<VersionedList<ChannelInfo>> => request('/admin/api/v1/channels'),

  models: (): Promise<VersionedList<VirtualModelInfo>> => request('/admin/api/v1/models'),

  saveCustomProvider: (version: number, input: Pick<ChannelPayload, 'name' | 'protocol' | 'baseUrl' | 'apiKey'> &
    { virtualModel: string; upstreamModel: string; enabled?: boolean }) =>
    request<{ version: number }>(`/admin/api/v1/channels/custom-provider?version=${version}`, body('POST', input)),
  saveChannel: (version: number, input: ChannelPayload, id?: number) =>
    request<{ version: number }>(`/admin/api/v1/channels${id ? `/${id}` : ''}?version=${version}`, body(id ? 'PUT' : 'POST', input)),
  statusChannel: (version: number, id: number, enabled: boolean) =>
    request<{ version: number }>(`/admin/api/v1/channels/${id}?version=${version}&enabled=${enabled}`, body('PATCH')),
  deleteChannel: (version: number, id: number) =>
    request<{ version: number }>(`/admin/api/v1/channels/${id}?version=${version}`, body('DELETE')),
  saveRoute: (version: number, input: RoutePayload, id?: number) =>
    request<{ version: number }>(`/admin/api/v1/routes${id ? `/${id}` : ''}?version=${version}`, body(id ? 'PUT' : 'POST', input)),
  deleteRoute: (version: number, id: number) =>
    request<{ version: number }>(`/admin/api/v1/routes/${id}?version=${version}`, body('DELETE')),
  importConfig: (version: number, yaml: string) =>
    request<{ version: number }>(`/admin/api/v1/config/import?version=${version}`, body('POST', { yaml })),
  accounts: () => request<DataList<UpstreamAccount> & { bindings: { keyId: number; accountId: number }[]; keyIds: number[] }>('/admin/api/v1/accounts'),
  createAnthropicAccount: (input: { name: string; apiKey: string; proxyId?: number }) =>
    request<{ id: number }>('/admin/api/v1/accounts/anthropic', body('POST', input)),
  replaceAnthropicKey: (id: number, apiKey: string) =>
    request<{ id: number }>(`/admin/api/v1/accounts/${id}/anthropic-key`, body('PUT', { apiKey })),
  createOpenAiAccount: (input: { name: string; apiKey: string; proxyId?: number }) =>
    request<{ id: number }>('/admin/api/v1/accounts/openai-key', body('POST', input)),
  replaceOpenAiKey: (id: number, apiKey: string) =>
    request<{ id: number }>(`/admin/api/v1/accounts/${id}/openai-key`, body('PUT', { apiKey })),
  loginClaude: (id?: number, proxyId?: number) => request<{ url: string; state: string }>(`/admin/api/v1/accounts/anthropic/login?${id ? `id=${id}` : proxyId ? `proxyId=${proxyId}` : ''}`, body('POST')),
  confirmClaude: (state: string, callback: string) => request<{ id: number }>('/admin/api/v1/accounts/anthropic/confirm', body('POST', { state, callback })),
  loginCodex: (id?: number, proxyId?: number) => request<{ url: string; state: string }>(`/admin/api/v1/accounts/codex/login?${id ? `id=${id}` : proxyId ? `proxyId=${proxyId}` : ''}`, body('POST')),
  confirmCodex: (state: string, callback: string) => request<{ id: number }>('/admin/api/v1/accounts/codex/confirm', body('POST', { state, callback })),
  importCodexAccounts: (input: unknown) => request<{ ids: number[]; skipped: number; errors: { row: number; message: string }[]; warnings: { row: number; message: string }[] }>('/admin/api/v1/accounts/codex/import', body('POST', input)),
  accountSettings: (id: number) => request<{ mappings: AccountMapping[]; version: number; priority: number; concurrency: number; groupIds: number[]; proxyId: number }>(`/admin/api/v1/accounts/${id}/settings`),
  testAccountModel: (id: number, model: string) => request<{ ok: boolean; elapsedMs: number; output: string | null; message: string | null }>(
    `/admin/api/v1/accounts/${id}/test-model`, body('POST', { model })),
  editAccount: (id: number, version: number, input: { name: string; enabled: boolean; mappings: AccountMapping[]; options: AccountOptions }) =>
    request<{ version: number }>(`/admin/api/v1/accounts/${id}?version=${version}`, body('PUT', input)),
  proxies: () => request<DataList<AccountProxy>>('/admin/api/v1/proxies'),
  listSub2Proxies: (params: {
    page?: number
    page_size?: number
    search?: string
    protocol?: string
    status?: string
    subscription_id?: number
    sort_by?: string
    sort_order?: string
  } = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
    })
    const qs = q.toString()
    return request<{ items: Sub2ProxyItem[]; data: Sub2ProxyItem[]; total: number; page: number; page_size: number; pages: number }>(`/admin/api/v1/proxies${qs ? `?${qs}` : ''}`)
  },
  getProxyCoreStatus: () => request<ProxyCoreStatus>('/admin/api/v1/proxies/core-status'),
  parseProxyPreview: (input: { text: string; default_protocol?: string; custom_dns?: string }) =>
    request<ProxyParsePreviewResult>('/admin/api/v1/proxies/parse-preview', body('POST', input)),
  resolveProxyEntryIP: (id: number, customDNS = '') =>
    request<{ entry_ip: string; entry_dns: string; message: string }>(`/admin/api/v1/proxies/${id}/resolve-entry-ip`, body('POST', { custom_dns: customDNS })),
  saveProxy: (input: Omit<AccountProxyInput, 'protocol'> & {
    protocol: string
    status?: string
    expires_at?: number | null
    fallback_mode?: string
    backup_proxy_id?: number | null
    expiry_warn_days?: number
    raw_line?: string
    entry_ip?: string
    entry_dns?: string
    node_config?: Record<string, unknown>
    raw_uri?: string
  }, id?: number) =>
    request(`/admin/api/v1/proxies${id ? `/${id}` : ''}`, body(id ? 'PUT' : 'POST', input)),
  deleteProxy: (id: number) => request(`/admin/api/v1/proxies/${id}`, body('DELETE')),
  testProxy: (id: number) => request<Sub2ProxyTestResult>(`/admin/api/v1/proxies/${id}/test`, body('POST')),
  checkProxyQuality: (id: number) => request<Sub2ProxyQualityResult>(`/admin/api/v1/proxies/${id}/quality-check`, body('POST')),
  checkDirectIPQuality: () => request<Sub2ProxyQualityResult>('/admin/api/v1/proxies/direct-check', body('POST')),
  getProxyAccounts: (id: number) => request<{ data: Sub2ProxyAccountSummary[] }>(`/admin/api/v1/proxies/${id}/accounts`),
  batchCreateProxies: (input: {
    text?: string
    default_protocol?: string
    custom_dns?: string
    skip_duplicates?: boolean
    source_tag?: string
    save_subscription?: boolean
    subscription_name?: string
    items?: unknown[]
  }) =>
    request<{
      created: number
      updated?: number
      skipped: number
      detected_format?: string
      pinned_entry_count?: number
      subscription_id?: number | null
      warnings?: string[]
      errors: string[]
    }>('/admin/api/v1/proxies/batch-create', body('POST', input)),
  batchDeleteProxies: (ids: number[]) =>
    request<{ deleted_ids: number[]; skipped: { id: number; reason: string }[] }>('/admin/api/v1/proxies/batch-delete', body('POST', { ids })),
  exportProxiesData: (ids: number[] = []) =>
    request<{ count: number; json: string }>('/admin/api/v1/proxies/data/export', body('POST', { ids })),
  importProxiesData: (rawJson: string, defaultProtocol = 'http', customDNS = '') =>
    request<{ created: number; updated?: number; skipped: number; detected_format?: string; pinned_entry_count?: number; warnings?: string[] }>(
      '/admin/api/v1/proxies/data/import',
      body('POST', { raw_json: rawJson, default_protocol: defaultProtocol, custom_dns: customDNS })
    ),
  listProxySubscriptions: () => request<{ data: ProxySubscriptionItem[] }>('/admin/api/v1/proxy-subscriptions'),
  createProxySubscription: (input: { name?: string; url: string; default_protocol?: string; custom_dns?: string; auto_sync?: boolean }) =>
    request<{ id: number; created: number; updated: number; skipped: number; pinned_entry_count?: number; sync_error?: string; warnings?: string[] }>(
      '/admin/api/v1/proxy-subscriptions',
      body('POST', input)
    ),
  syncProxySubscription: (id: number, pruneMissing = false) =>
    request<{ created: number; updated: number; skipped: number; pruned: number; total_parsed: number; pinned_entry_count?: number; warnings?: string[] }>(
      `/admin/api/v1/proxy-subscriptions/${id}/sync`,
      body('POST', { prune_missing: pruneMissing })
    ),
  deleteProxySubscription: (id: number, deleteNodes = false) =>
    request<{ deleted: boolean; deleted_nodes: number }>(
      `/admin/api/v1/proxy-subscriptions/${id}${deleteNodes ? '?delete_nodes=1' : ''}`,
      body('DELETE')
    ),
  groups: () => request<DataList<AccountGroup>>('/admin/api/v1/groups'),
  preferGroupAccount: (id: number, accountId: number | null) =>
    request(`/admin/api/v1/groups/${id}/preferred-account`, body('PUT', { accountId })),
  reorderGroupAccounts: (id: number, accountIds: number[]) =>
    request(`/admin/api/v1/groups/${id}/account-order`, body('PUT', { accountIds })),
  saveGroup: (input: AccountGroupInput, id?: number) => request<{ id: number }>(`/admin/api/v1/groups${id ? `/${id}` : ''}`, body(id ? 'PUT' : 'POST', input)),
  deleteGroup: (id: number) => request(`/admin/api/v1/groups/${id}`, body('DELETE')),
  bulkAccounts: (ids: number[], action: {enabled?: boolean; schedulable?: boolean}) => request('/admin/api/v1/accounts/bulk', body('POST', { ids, ...action })),
  bulkKeys: (ids: number[], action: {enabled?: boolean; groupId?: number}) => request('/admin/api/v1/keys/bulk', body('POST', { ids, ...action })),
  saveKeyIps: (id: number, ipAllow: string[], ipDeny: string[]) => request(`/admin/api/v1/keys/${id}/ips`, body('PUT', { ipAllow, ipDeny })),
  keys: () => request<DataList<GatewayKey>>('/admin/api/v1/keys'),
  saveKey: (input: GatewayKeyInput, id?: number) => request<{ id: number }>(`/admin/api/v1/keys${id ? `/${id}` : ''}`, body(id ? 'PUT' : 'POST', input)),
  resetKeyUsage: (id: number, total: boolean) => request(`/admin/api/v1/keys/${id}/reset-usage?total=${total}`, body('POST')),
  deleteKey: (id: number) => request(`/admin/api/v1/keys/${id}`, body('DELETE')),
  useKey: (id: number) => request<{name: string; apiKey: string; models: AccountMapping[]}>(`/admin/api/v1/keys/${id}/use`, body('POST')),
  loginWork: (realm: string, id?: number, proxyId?: number) => request<{ url: string; ticket: string }>(`/admin/api/v1/accounts/workbuddy/login?realm=${encodeURIComponent(realm)}${id ? `&id=${id}` : proxyId ? `&proxyId=${proxyId}` : ''}`, body('POST')),
  confirmWork: (ticket: string) => request<{ id: number }>('/admin/api/v1/accounts/workbuddy/confirm', body('POST', { ticket })),
  importWork: (input: unknown) => request<{ id: number }>('/admin/api/v1/accounts/workbuddy/import', body('POST', input)),
  statusAccount: (id: number, enabled: boolean) => request(`/admin/api/v1/accounts/${id}?enabled=${enabled}`, body('PATCH')),
  deleteAccount: (id: number) => request(`/admin/api/v1/accounts/${id}`, body('DELETE')),
  accountModels: (id: number) => request<DataList<string>>(`/admin/api/v1/accounts/${id}/models`),
  accountUsage: (id: number) => request<AccountUsageStats>(`/admin/api/v1/accounts/${id}/usage-stats`),
  codexWakeups: () => request<CodexWakeupOverview>('/admin/api/v1/accounts/wakeups'),
  saveCodexWakeup: (input: CodexWakeupInput, id?: string) => request<{ ok: boolean }>(
    `/admin/api/v1/accounts/wakeups${id ? `/${id}` : ''}`, body(id ? 'PUT' : 'POST', input)),
  runCodexWakeup: (id: string) => request<{ ok: boolean }>(`/admin/api/v1/accounts/wakeups/${id}/run`, body('POST')),
  deleteCodexWakeup: (id: string) => request<{ ok: boolean }>(`/admin/api/v1/accounts/wakeups/${id}`, body('DELETE')),
  codexDesktopAccounts: () => request<DataList<CodexDesktopAccount>>('/admin/api/v1/codex-desktop/accounts'),
  switchCodexDesktop: (accountId: number) => request<{ accountId: number }>(
    '/admin/api/v1/codex-desktop/switch', body('POST', { accountId })),
  codexStatus: (id: number) => request<CodexAccountStatus>(`/admin/api/v1/accounts/${id}/codex-status`),
  resetCodexQuota: (id: number, creditId: string) => request<{ windowsReset: number }>(`/admin/api/v1/accounts/${id}/codex-status/reset`, body('POST', { creditId })),
  accountCredits: (id: number) => request<{ available: boolean; credits?: number }>(`/admin/api/v1/accounts/${id}/credits`, body('POST')),

  statsOverview: (): Promise<StatsOverview> => request('/admin/api/v1/stats/overview'),

  statsByModel: (): Promise<DataList<ModelStat>> => request('/admin/api/v1/stats/by-model'),

  statsByChannel: (): Promise<DataList<ChannelStat>> => request('/admin/api/v1/stats/by-channel'),

  timeseries: (): Promise<DataList<TimeseriesPoint>> => request('/admin/api/v1/stats/timeseries'),

  logs: (params: LogQuery = {}): Promise<RelayLogPage> => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') {
        q.set(k, String(v))
      }
    })
    return request(`/admin/api/v1/logs?${q.toString()}`)
  },

  logDetail: (requestId: string): Promise<Record<string, unknown>> =>
    request(`/admin/api/v1/logs/${encodeURIComponent(requestId)}`),

  breaker: (channelId: number, model: string): Promise<{ state: string }> =>
    request(`/admin/api/v1/breaker/${channelId}/${encodeURIComponent(model)}`),

  // ── Prompt 版本 ──
  savePrompt: (payload: SavePromptPayload): Promise<{ id: number; saved: boolean }> =>
    request('/admin/api/v1/prompts', { method: 'POST', body: JSON.stringify(payload) }),

  listPrompts: (params: { limit?: number; model?: string } = {}): Promise<
    DataList<PromptVersion> & { total: number }
  > => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') q.set(k, String(v))
    })
    return request(`/admin/api/v1/prompts?${q.toString()}`)
  },

  getPrompt: (id: number): Promise<PromptVersion> => request(`/admin/api/v1/prompts/${id}`),

  deletePrompt: (id: number): Promise<{ deleted: number }> =>
    request(`/admin/api/v1/prompts/${id}`, { method: 'DELETE' })
}

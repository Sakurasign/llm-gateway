export type CcSwitchClientType = 'codex' | 'claude' | 'gemini'

export interface CcSwitchImportConfig {
  app: string
  endpoint: string
  model?: string
}

export interface CcSwitchImportDeeplinkInput {
  baseUrl: string
  platform?: string | null
  clientType?: CcSwitchClientType
  providerName: string
  apiKey: string
  model?: string
  usageScript?: string
}

export const DEFAULT_CODEX_CC_SWITCH_MODEL = 'gpt-5.4'

/**
 * Balance query CC Switch runs against the imported provider.
 * Mirrors Sub2API's CC_SWITCH_USAGE_SCRIPT against `GET /v1/usage`.
 */
export const CC_SWITCH_USAGE_SCRIPT = `({
    request: {
      url: "{{baseUrl}}".replace(/\\/+$/, "").replace(/\\/v1$/, "") + "/v1/usage",
      method: "GET",
      headers: { "Authorization": "Bearer {{apiKey}}" }
    },
    extractor: function(response) {
      const remaining = response?.remaining ?? response?.quota?.remaining ?? response?.balance;
      const unit = response?.unit ?? response?.quota?.unit ?? "USD";
      return {
        isValid: response?.is_active ?? response?.isValid ?? true,
        remaining,
        unit
      };
    }
  })`

/**
 * Mirrors Sub2API's codexAuthConfig.ts for Codex CLI providers imported via CC Switch.
 */
export function buildCodexApiKeyAuthConfig(apiKey: string): string {
  return `requires_openai_auth = false
experimental_bearer_token = ${JSON.stringify(apiKey)}
http_headers = { "x-openai-actor-authorization" = "local-image-extension" }`
}

function withoutTrailingSlashes(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '').replace(/\/v1$/, '')
}

function encodeBase64UTF8(text: string): string {
  const bytes = new TextEncoder().encode(text)
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''))
}

export function resolveCcSwitchImportConfig(
  platform: string | undefined | null,
  clientType: CcSwitchClientType | undefined,
  baseUrl: string,
  model?: string
): CcSwitchImportConfig {
  const cleanOrigin = withoutTrailingSlashes(baseUrl)
  const p = (platform || '').toLowerCase()

  if (clientType === 'codex' || (!clientType && (p === 'openai' || p === 'codex' || p === 'codex_subscription'))) {
    return {
      app: 'codex',
      endpoint: cleanOrigin,
      model: model?.trim() || DEFAULT_CODEX_CC_SWITCH_MODEL
    }
  }
  if (clientType === 'gemini' || (!clientType && p === 'gemini')) {
    return {
      app: 'gemini',
      endpoint: cleanOrigin
    }
  }
  return {
    app: 'claude',
    endpoint: cleanOrigin
  }
}

export function buildCcSwitchImportDeeplink(input: CcSwitchImportDeeplinkInput): string {
  const config = resolveCcSwitchImportConfig(input.platform, input.clientType, input.baseUrl, input.model)
  const usageScript = input.usageScript || CC_SWITCH_USAGE_SCRIPT
  const homepage = withoutTrailingSlashes(input.baseUrl)

  const entries: [string, string][] = [
    ['resource', 'provider'],
    ['app', config.app],
    ['name', input.providerName],
    ['homepage', homepage],
    ['endpoint', config.endpoint],
    ['apiKey', input.apiKey],
    ['configFormat', 'json'],
    ['usageEnabled', 'true'],
    ['usageScript', btoa(usageScript)],
    ['usageAutoInterval', '30']
  ]

  if (config.model) {
    entries.splice(2, 0, ['model', config.model])
  }

  if (config.app === 'codex') {
    const codexConfig = `model_provider = "sakura"
model = ${JSON.stringify(config.model)}
web_search = "live"

[model_providers.sakura]
name = ${JSON.stringify(input.providerName)}
base_url = ${JSON.stringify(config.endpoint)}
wire_api = "responses"
${buildCodexApiKeyAuthConfig(input.apiKey)}
`
    const payload = JSON.stringify({ config: codexConfig })
    entries.push(['config', encodeBase64UTF8(payload)])
  }

  return `ccswitch://v1/import?${new URLSearchParams(entries).toString()}`
}

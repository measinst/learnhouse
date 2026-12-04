/**
 * Server-only: Microsoft (Entra ID) sign-in configuration for the web app.
 * Never import this from a client component; it reads the client secret.
 *
 * The same variables configure the API (apps/api/src/services/auth/microsoft.py),
 * which is where every token is actually validated. This module mirrors the
 * API's "is it configured" rule so the button is hidden whenever the API
 * would refuse the sign-in anyway.
 */

const MULTI_TENANT_ALIASES = new Set(['common', 'organizations', 'consumers'])
const TENANT_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export interface MicrosoftWebConfig {
  clientId: string
  clientSecret: string
  /** Tenant GUID, or a multi-tenant alias backed by an explicit allow-list. */
  tenant: string
}

export function getMicrosoftWebConfig(): MicrosoftWebConfig | null {
  const clientId = (process.env.LEARNHOUSE_MICROSOFT_CLIENT_ID || '').trim()
  const clientSecret = (process.env.LEARNHOUSE_MICROSOFT_CLIENT_SECRET || '').trim()
  const tenant = (process.env.LEARNHOUSE_MICROSOFT_TENANT_ID || '').trim().toLowerCase()
  if (!clientId || !clientSecret || !tenant) return null

  if (MULTI_TENANT_ALIASES.has(tenant)) {
    // Same rule as the API: a multi-tenant authority needs an explicit list of
    // tenant GUIDs. Without one the API refuses every token, so offer nothing.
    const allowList = (process.env.LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS || '')
      .split(',')
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean)
    if (allowList.length === 0 || !allowList.every((t) => TENANT_GUID.test(t))) return null
  } else if (!TENANT_GUID.test(tenant)) {
    return null
  }

  return { clientId, clientSecret, tenant }
}

export function isMicrosoftSignInConfigured(): boolean {
  return getMicrosoftWebConfig() !== null
}

export function microsoftAuthority(tenant: string): string {
  return `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0`
}

export const MICROSOFT_SCOPES = 'openid profile email'

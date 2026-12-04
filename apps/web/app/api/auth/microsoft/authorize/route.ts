import { NextRequest, NextResponse } from 'next/server'
import { MICROSOFT_SCOPES, getMicrosoftWebConfig, microsoftAuthority } from '@services/auth/microsoftConfig'
import { BASE64URL_43, MICROSOFT_CALLBACK_PATH } from '@services/auth/oauthPkce'

// Builds the Microsoft authorize URL. The client ID and tenant stay server-side,
// like the Google route. The browser supplies the per-sign-in values (state,
// hashed nonce, PKCE challenge) and keeps their secrets in its own state cookie.
export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { redirect_uri, state, nonce, code_challenge } = body ?? {}

    try {
      const ru = new URL(redirect_uri)
      if ((ru.protocol !== 'http:' && ru.protocol !== 'https:') || ru.pathname !== MICROSOFT_CALLBACK_PATH) {
        return NextResponse.json({ error: 'Invalid redirect_uri' }, { status: 400 })
      }
    } catch {
      return NextResponse.json({ error: 'Invalid redirect_uri' }, { status: 400 })
    }
    if (typeof state !== 'string' || !state || state.length > 4096) {
      return NextResponse.json({ error: 'Invalid state' }, { status: 400 })
    }
    if (typeof nonce !== 'string' || !BASE64URL_43.test(nonce)) {
      return NextResponse.json({ error: 'Invalid nonce' }, { status: 400 })
    }
    if (typeof code_challenge !== 'string' || !BASE64URL_43.test(code_challenge)) {
      return NextResponse.json({ error: 'Invalid code_challenge' }, { status: 400 })
    }

    const config = getMicrosoftWebConfig()
    if (!config) {
      return NextResponse.json({ error: 'Microsoft sign-in is not configured' }, { status: 500 })
    }

    const url = new URL(`${microsoftAuthority(config.tenant)}/authorize`)
    url.searchParams.set('client_id', config.clientId)
    url.searchParams.set('response_type', 'code')
    url.searchParams.set('response_mode', 'query')
    url.searchParams.set('redirect_uri', redirect_uri)
    url.searchParams.set('scope', MICROSOFT_SCOPES)
    url.searchParams.set('state', state)
    url.searchParams.set('nonce', nonce)
    url.searchParams.set('code_challenge', code_challenge)
    url.searchParams.set('code_challenge_method', 'S256')
    // Shared and kiosk machines: always let the person pick the account.
    url.searchParams.set('prompt', 'select_account')

    return NextResponse.json({ url: url.toString() })
  } catch (error: any) {
    console.error('Microsoft authorize error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

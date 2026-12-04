import { NextRequest, NextResponse } from 'next/server'
import { MICROSOFT_SCOPES, getMicrosoftWebConfig, microsoftAuthority } from '@services/auth/microsoftConfig'
import { MICROSOFT_CALLBACK_PATH, PKCE_VERIFIER } from '@services/auth/oauthPkce'

// Redeems the authorization code (with the client secret and the PKCE verifier)
// and hands back ONLY the ID token. The API validates it; this route trusts
// nothing in it. The Graph access token Microsoft also returns is dropped: the
// app has no use for it, and a token never sent to the browser cannot leak there.
export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { code, redirect_uri, code_verifier } = body ?? {}

    if (typeof code !== 'string' || !code || code.length > 8192) {
      return NextResponse.json({ error: 'Missing required parameters' }, { status: 400 })
    }
    if (typeof code_verifier !== 'string' || !PKCE_VERIFIER.test(code_verifier)) {
      return NextResponse.json({ error: 'Invalid code_verifier' }, { status: 400 })
    }
    // Same shape check as the Google route; Entra enforces the exact registered URI.
    try {
      const ru = new URL(redirect_uri)
      if ((ru.protocol !== 'http:' && ru.protocol !== 'https:') || ru.pathname !== MICROSOFT_CALLBACK_PATH) {
        return NextResponse.json({ error: 'Invalid redirect_uri' }, { status: 400 })
      }
    } catch {
      return NextResponse.json({ error: 'Invalid redirect_uri' }, { status: 400 })
    }

    const config = getMicrosoftWebConfig()
    if (!config) {
      return NextResponse.json({ error: 'Microsoft sign-in is not configured' }, { status: 500 })
    }

    const tokenResponse = await fetch(`${microsoftAuthority(config.tenant)}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        grant_type: 'authorization_code',
        code,
        redirect_uri,
        code_verifier,
        scope: MICROSOFT_SCOPES,
      }),
    })

    if (!tokenResponse.ok) {
      const errorData = await tokenResponse.json().catch(() => ({}))
      // Log the error code and the AADSTS line; never the request (it holds the secret).
      const firstLine = typeof errorData.error_description === 'string'
        ? errorData.error_description.split(/\r?\n/)[0]
        : ''
      console.error('Microsoft token exchange failed:', errorData.error, firstLine)
      return NextResponse.json(
        { error: firstLine || 'Microsoft sign-in failed' },
        { status: tokenResponse.status >= 500 ? 502 : 400 }
      )
    }

    const tokenData = await tokenResponse.json()
    if (typeof tokenData.id_token !== 'string' || !tokenData.id_token) {
      return NextResponse.json({ error: 'Microsoft did not return an ID token' }, { status: 502 })
    }

    return NextResponse.json({ id_token: tokenData.id_token })
  } catch (error: any) {
    console.error('Microsoft token exchange error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

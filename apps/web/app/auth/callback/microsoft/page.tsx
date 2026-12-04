'use client'

import React, { useEffect, useState } from 'react'
import { useSearchParams, useRouter } from 'next/navigation'
import { Loader2, AlertTriangle, ShieldAlert } from 'lucide-react'
import Link from 'next/link'
import { useAuth, validateOAuthState } from '@components/Contexts/AuthContext'
import { getLEARNHOUSE_DOMAIN_VAL, getLEARNHOUSE_TOP_DOMAIN_VAL, getAPIUrl } from '@services/config/config'
import { getErrorMessage } from '@services/utils/ts/errorMessage'
import { MICROSOFT_CALLBACK_PATH } from '@services/auth/oauthPkce'

/**
 * Microsoft (Entra ID) OAuth callback. Same shape as /auth/callback/google:
 * bounce to a registered custom domain if the flow started there, validate the
 * CSRF state, redeem the code server-side, then hand the result to the API.
 *
 * The difference is what is handed over: the ID token plus the raw nonce kept
 * in this browser's state cookie (alongside the PKCE verifier). The API checks
 * the token's signature, tenant, audience, expiry and that nonce. Nothing here
 * decodes or trusts the token.
 */
export default function MicrosoftCallbackPage() {
  const searchParams = useSearchParams()
  const router = useRouter()
  const { signIn } = useAuth()
  const [error, setError] = useState<string | null>(null)
  const [status, setStatus] = useState<'loading' | 'success' | 'error' | 'csrf_error'>('loading')

  useEffect(() => {
    const handleCallback = async () => {
      const code = searchParams.get('code')
      const state = searchParams.get('state')
      const errorParam = searchParams.get('error')

      if (errorParam) {
        // error_description carries the AADSTS code, which is what an admin needs.
        const description = (searchParams.get('error_description') || '').split(/\r?\n/)[0]
        setError(`Microsoft sign-in failed: ${description || errorParam}`)
        setStatus('error')
        return
      }

      if (!code) {
        setError('No authorization code received from Microsoft')
        setStatus('error')
        return
      }

      if (!state) {
        setError('Missing state parameter - potential security issue')
        setStatus('csrf_error')
        return
      }

      // Bounce to the custom domain the flow started on, exactly as the Google
      // callback does: only to the platform host or a domain the backend
      // confirms is registered, never to an arbitrary returnOrigin.
      try {
        const stateData = JSON.parse(atob(state))
        let bounceOrigin: string | null = null
        if (typeof stateData.returnOrigin === 'string') {
          try {
            const u = new URL(stateData.returnOrigin)
            if (u.protocol === 'http:' || u.protocol === 'https:') {
              const host = u.hostname
              const topDomain = getLEARNHOUSE_TOP_DOMAIN_VAL()
              const isPlatformHost = !!topDomain && (host === topDomain || host.endsWith(`.${topDomain}`))
              if (isPlatformHost) {
                bounceOrigin = u.origin
              } else {
                try {
                  const r = await fetch(
                    `${getAPIUrl()}orgs/resolve/domain/${encodeURIComponent(host)}`,
                    { signal: AbortSignal.timeout(5000) },
                  )
                  if (r.ok) bounceOrigin = u.origin
                } catch {
                  /* verification failed — do not bounce */
                }
              }
            }
          } catch {
            /* malformed returnOrigin — ignore */
          }
        }
        if (bounceOrigin && bounceOrigin !== window.location.origin) {
          const bounceUrl = new URL(MICROSOFT_CALLBACK_PATH, bounceOrigin)
          searchParams.forEach((value, key) => {
            bounceUrl.searchParams.set(key, value)
          })
          window.location.href = bounceUrl.toString()
          return
        }
      } catch {
        // State parsing failed; CSRF validation below rejects it.
      }

      const stateValidation = validateOAuthState(state)
      if (!stateValidation.valid || !stateValidation.pkceVerifier || !stateValidation.nonce) {
        setError('Invalid or expired authentication request. Please try again.')
        setStatus('csrf_error')
        return
      }

      const { callbackUrl, pkceVerifier, nonce } = stateValidation

      let orgId: number | undefined
      let inviteCode: string | undefined
      try {
        for (const cookie of document.cookie.split(';')) {
          const [name, value] = cookie.trim().split('=')
          if (name === 'LH_oauth_org_id' && value) {
            orgId = parseInt(value, 10)
            if (isNaN(orgId)) orgId = undefined
          } else if (name === 'LH_oauth_invite_code' && value) {
            inviteCode = decodeURIComponent(value)
          }
        }
      } catch {
        // Ignore cookie parsing errors
      }

      // Consume the org-context cookies so a stale org can't bleed into a later attempt.
      try {
        const topDomain = getLEARNHOUSE_TOP_DOMAIN_VAL()
        const domainAttr = topDomain && topDomain !== 'localhost' ? `; domain=.${topDomain}` : ''
        for (const n of ['LH_oauth_org_id', 'LH_oauth_orgslug', 'LH_oauth_invite_code']) {
          document.cookie = `${n}=; path=/; max-age=0`
          if (domainAttr) document.cookie = `${n}=; path=/; max-age=0${domainAttr}`
        }
      } catch {
        // best-effort cleanup
      }

      try {
        // Must equal the redirect_uri sent to /authorize (always the main domain).
        const oauthRedirectUri = `${window.location.protocol}//${getLEARNHOUSE_DOMAIN_VAL()}${MICROSOFT_CALLBACK_PATH}`

        const tokenResponse = await fetch('/api/auth/microsoft/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            code,
            redirect_uri: oauthRedirectUri,
            code_verifier: pkceVerifier,
          }),
        })

        if (!tokenResponse.ok) {
          const err = await tokenResponse.json().catch(() => ({}))
          throw new Error(
            typeof err.error === 'string' && err.error
              ? err.error
              : 'Failed to exchange the Microsoft authorization code.'
          )
        }

        const { id_token: idToken } = await tokenResponse.json()
        if (!idToken) {
          throw new Error('Invalid token response from Microsoft')
        }

        const oauthParams = new URLSearchParams()
        if (orgId) oauthParams.set('org_id', String(orgId))
        if (orgId && inviteCode) oauthParams.set('invite_code', inviteCode)
        const oauthUrl = oauthParams.toString()
          ? `/api/auth/oauth?${oauthParams.toString()}`
          : '/api/auth/oauth'

        const oauthResponse = await fetch(oauthUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ provider: 'microsoft', id_token: idToken, nonce }),
          credentials: 'include',
        })

        if (!oauthResponse.ok) {
          const errorData = await oauthResponse.json().catch(() => ({}))
          throw new Error(getErrorMessage(errorData.detail, 'Failed to authenticate'))
        }

        const data = await oauthResponse.json()

        // An account with 2FA enrolled gets a pending challenge, not a session.
        if (data.mfa_required && data.mfa_token) {
          const mfaParams = new URLSearchParams({ mfa_token: data.mfa_token })
          const next = new URLSearchParams(window.location.search).get('next')
          if (next && /^\/(?!\/)/.test(next)) mfaParams.set('redirect_to', next)
          router.push(`/auth/login?${mfaParams.toString()}`)
          return
        }

        if (!data.tokens?.access_token) {
          throw new Error('Invalid response from server')
        }

        const result = await signIn('credentials', {
          redirect: false,
          sso: 'true',
          sso_access_token: data.tokens.access_token,
          sso_refresh_token: data.tokens.refresh_token,
          sso_user: JSON.stringify(data.user),
          sso_expiry: data.tokens.expiry,
          callbackUrl,
        })

        if (result && !result.ok) {
          throw new Error(result.error || 'Failed to complete sign in')
        }

        setStatus('success')
        router.push(callbackUrl)
      } catch (err: any) {
        console.error('Microsoft OAuth callback error:', err)
        setError(err.message || 'Authentication failed')
        setStatus('error')
      }
    }

    handleCallback()
  }, [searchParams, router, signIn])

  if (status === 'loading') {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-50">
        <div className="text-center">
          <div className="flex justify-center mb-4">
            <Loader2 className="w-12 h-12 text-gray-600 animate-spin" />
          </div>
          <h1 className="text-xl font-semibold text-gray-800 mb-2">Completing sign in...</h1>
          <p className="text-gray-500">Please wait while we authenticate you.</p>
        </div>
      </div>
    )
  }

  if (status === 'csrf_error' || status === 'error') {
    const isCsrf = status === 'csrf_error'
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-50">
        <div className="text-center max-w-md mx-auto p-6">
          <div className="flex justify-center mb-4">
            <div className={`p-3 rounded-full ${isCsrf ? 'bg-amber-100' : 'bg-red-100'}`}>
              {isCsrf ? (
                <ShieldAlert className="w-12 h-12 text-amber-600" />
              ) : (
                <AlertTriangle className="w-12 h-12 text-red-600" />
              )}
            </div>
          </div>
          <h1 className="text-xl font-semibold text-gray-800 mb-2">
            {isCsrf ? 'Security Check Failed' : 'Authentication Failed'}
          </h1>
          <p className="text-gray-600 mb-2">{error}</p>
          {isCsrf && (
            <p className="text-gray-500 text-sm mb-6">
              This can happen if the login session expired or if you followed an old link.
              Please start the login process again.
            </p>
          )}
          <div className="space-y-3 mt-6">
            <Link
              href="/login"
              className="block w-full py-2 px-4 bg-black text-white rounded-md hover:bg-gray-800 transition-colors"
            >
              {isCsrf ? 'Go to Login' : 'Try Again'}
            </Link>
            <Link
              href="/"
              className="block w-full py-2 px-4 bg-gray-100 text-gray-700 rounded-md hover:bg-gray-200 transition-colors"
            >
              Go Home
            </Link>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50">
      <div className="text-center">
        <div className="flex justify-center mb-4">
          <Loader2 className="w-12 h-12 text-green-600 animate-spin" />
        </div>
        <h1 className="text-xl font-semibold text-gray-800 mb-2">Success!</h1>
        <p className="text-gray-500">Redirecting you now...</p>
      </div>
    </div>
  )
}

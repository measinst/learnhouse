/**
 * Browser-side helpers for the Microsoft (Entra ID) authorization-code + PKCE
 * flow. Safe to import from client components: no secrets, no env.
 *
 * Two random values are generated per sign-in and kept in the OAuth state
 * cookie until the callback consumes them:
 *
 * - the PKCE `code_verifier`; only its S256 challenge goes to Microsoft;
 * - a raw nonce; only its SHA-256 goes to Microsoft (and so into the ID
 *   token). The API checks the raw value against the token, so a leaked ID
 *   token cannot be redeemed without the browser that started the flow.
 */

export const MICROSOFT_CALLBACK_PATH = '/auth/callback/microsoft'

/** RFC 7636 / base64url without padding. */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''
  bytes.forEach((b) => {
    binary += String.fromCharCode(b)
  })
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 32 random bytes, base64url: 43 characters. */
export function randomUrlSafe(byteLength: number = 32): string {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return base64UrlEncode(bytes)
}

/** base64url(SHA-256(value)): the PKCE S256 challenge and the hashed nonce. */
export async function sha256UrlSafe(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return base64UrlEncode(new Uint8Array(digest))
}

export interface PkceAndNonce {
  codeVerifier: string
  codeChallenge: string
  rawNonce: string
  nonceHash: string
}

export async function createPkceAndNonce(): Promise<PkceAndNonce> {
  const codeVerifier = randomUrlSafe()
  const rawNonce = randomUrlSafe()
  return {
    codeVerifier,
    codeChallenge: await sha256UrlSafe(codeVerifier),
    rawNonce,
    nonceHash: await sha256UrlSafe(rawNonce),
  }
}

// What the Next.js routes accept, so a malformed value never reaches Microsoft.
export const BASE64URL_43 = /^[A-Za-z0-9_-]{43}$/
export const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/

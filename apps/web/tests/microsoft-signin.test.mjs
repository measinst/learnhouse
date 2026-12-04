// Web side of Microsoft (Entra ID) sign-in. The API validates every token;
// these pin what the web app sends to Microsoft and when it offers the button.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";

import {
  BASE64URL_43,
  PKCE_VERIFIER,
  createPkceAndNonce,
  sha256UrlSafe,
} from "../services/auth/oauthPkce.ts";
import { getMicrosoftWebConfig } from "../services/auth/microsoftConfig.ts";
import { POST as authorize } from "../app/api/auth/microsoft/authorize/route.ts";
import { POST as redeem } from "../app/api/auth/microsoft/token/route.ts";

const TENANT = "11111111-2222-3333-4444-555555555555";
const ENV_KEYS = [
  "LEARNHOUSE_MICROSOFT_CLIENT_ID",
  "LEARNHOUSE_MICROSOFT_CLIENT_SECRET",
  "LEARNHOUSE_MICROSOFT_TENANT_ID",
  "LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS",
];
let saved;

beforeEach(() => {
  saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  process.env.LEARNHOUSE_MICROSOFT_CLIENT_ID = "client-id";
  process.env.LEARNHOUSE_MICROSOFT_CLIENT_SECRET = "client-secret";
  process.env.LEARNHOUSE_MICROSOFT_TENANT_ID = TENANT;
  delete process.env.LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS;
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

const post = (body) =>
  new Request("http://localhost/api", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

describe("PKCE and nonce", () => {
  test("S256 matches the RFC 7636 appendix B vector", async () => {
    expect(await sha256UrlSafe("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
  });

  test("each sign-in gets fresh values, and only hashes are sent", async () => {
    const a = await createPkceAndNonce();
    const b = await createPkceAndNonce();
    expect(a.codeVerifier).not.toBe(b.codeVerifier);
    expect(a.rawNonce).not.toBe(b.rawNonce);
    expect(PKCE_VERIFIER.test(a.codeVerifier)).toBe(true);
    expect(BASE64URL_43.test(a.codeChallenge)).toBe(true);
    expect(a.nonceHash).toBe(await sha256UrlSafe(a.rawNonce));
    expect(a.nonceHash).not.toBe(a.rawNonce);
  });
});

describe("configuration mirrors the API", () => {
  test("a tenant GUID with id and secret is configured", () => {
    expect(getMicrosoftWebConfig()).toEqual({
      clientId: "client-id",
      clientSecret: "client-secret",
      tenant: TENANT,
    });
  });

  test.each(["common", "organizations", "consumers"])(
    "%s is refused without an allow-list",
    (alias) => {
      process.env.LEARNHOUSE_MICROSOFT_TENANT_ID = alias;
      expect(getMicrosoftWebConfig()).toBeNull();
      process.env.LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS = `${TENANT},not-a-guid`;
      expect(getMicrosoftWebConfig()).toBeNull();
      process.env.LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS = TENANT;
      expect(getMicrosoftWebConfig()?.tenant).toBe(alias);
    },
  );

  test("a domain name instead of a tenant GUID is refused", () => {
    process.env.LEARNHOUSE_MICROSOFT_TENANT_ID = "contoso.onmicrosoft.com";
    expect(getMicrosoftWebConfig()).toBeNull();
  });

  test("no secret, no button", () => {
    delete process.env.LEARNHOUSE_MICROSOFT_CLIENT_SECRET;
    expect(getMicrosoftWebConfig()).toBeNull();
  });
});

describe("/api/auth/microsoft/authorize", () => {
  const valid = async () => {
    const s = await createPkceAndNonce();
    return {
      redirect_uri: "https://lms.example.com/auth/callback/microsoft",
      state: "c3RhdGU",
      nonce: s.nonceHash,
      code_challenge: s.codeChallenge,
    };
  };

  test("builds a code + PKCE request for the configured tenant", async () => {
    const body = await valid();
    const res = await authorize(post(body));
    expect(res.status).toBe(200);
    const url = new URL((await res.json()).url);
    expect(url.origin + url.pathname).toBe(
      `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`,
    );
    const p = Object.fromEntries(url.searchParams);
    expect(p).toMatchObject({
      client_id: "client-id",
      response_type: "code",
      scope: "openid profile email",
      nonce: body.nonce,
      code_challenge: body.code_challenge,
      code_challenge_method: "S256",
      state: body.state,
    });
    expect(url.search).not.toContain("client-secret");
  });

  test.each([
    ["redirect_uri", "https://lms.example.com/somewhere/else"],
    ["redirect_uri", "javascript:alert(1)"],
    ["nonce", "too-short"],
    ["code_challenge", "plain-challenge"],
    ["state", ""],
  ])("refuses a bad %s", async (field, value) => {
    const res = await authorize(post({ ...(await valid()), [field]: value }));
    expect(res.status).toBe(400);
  });

  test("offers nothing when not configured", async () => {
    process.env.LEARNHOUSE_MICROSOFT_TENANT_ID = "common";
    const res = await authorize(post(await valid()));
    expect(res.status).toBe(500);
  });
});

describe("/api/auth/microsoft/token", () => {
  test("refuses a malformed verifier before calling Microsoft", async () => {
    const res = await redeem(
      post({
        code: "abc",
        redirect_uri: "https://lms.example.com/auth/callback/microsoft",
        code_verifier: "short",
      }),
    );
    expect(res.status).toBe(400);
  });

  test("returns only the ID token", async () => {
    const realFetch = globalThis.fetch;
    let sent;
    globalThis.fetch = async (url, init) => {
      sent = { url: String(url), body: new URLSearchParams(init.body) };
      return Response.json({ id_token: "header.payload.sig", access_token: "graph", refresh_token: "r" });
    };
    try {
      const { codeVerifier } = await createPkceAndNonce();
      const res = await redeem(
        post({
          code: "abc",
          redirect_uri: "https://lms.example.com/auth/callback/microsoft",
          code_verifier: codeVerifier,
        }),
      );
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ id_token: "header.payload.sig" });
      expect(sent.url).toBe(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`);
      expect(sent.body.get("code_verifier")).toBe(codeVerifier);
      expect(sent.body.get("grant_type")).toBe("authorization_code");
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

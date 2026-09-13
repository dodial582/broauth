/**
 * `@broauth/client` — a drop-in BroAuth client.
 *
 * The point of this package is that a developer integrating BroAuth should
 * never touch OPAQUE, DPoP, JWK thumbprints or proof replay. They call
 * `login()` and then `fetch()`, and the zero-trust properties hold because the
 * SDK cannot express the insecure version.
 *
 * ```ts
 * const auth = await createBroauthClient({ issuer: "https://id.example.com" });
 * await auth.register("a@example.com", "correct horse battery staple");
 * await auth.login("a@example.com", "correct horse battery staple");
 * const me = await auth.fetch("/v1/me");   // DPoP-signed automatically
 * ```
 *
 * ## What is deliberately NOT exposed
 *
 * There is no way to obtain the raw DPoP private key, and no way to send a
 * request without a proof. The key lives inside the WebAssembly module for the
 * lifetime of the client and is never serialised — so "accidentally logging the
 * key" and "forgetting to sign one endpoint" are not reachable states rather
 * than documented warnings.
 *
 * ## The password
 *
 * The password is passed to the OPAQUE client and never sent to the server, by
 * construction of the protocol — the server stores no password-equivalent and
 * learns nothing from a login. That is a property of OPAQUE, not of this SDK;
 * this SDK's contribution is that the caller cannot bypass it.
 */

// The wasm-bindgen bundle is vendored so the SDK has no build-time dependency
// on the Rust workspace. It is the SAME artifact the served login page uses.
// @ts-ignore - generated JS, typed by its sibling .d.ts
import init, {
  DpopKey,
  register_start,
  login_start,
  generate_device_public_key,
} from "../vendor/broauth_web.js";

export interface BroauthOptions {
  /** Base URL of the BroAuth deployment, e.g. `https://id.example.com`. */
  issuer: string;
  /**
   * Where to persist the session id between page loads.
   *
   * Defaults to in-memory, which is the safest option and the right one for
   * Node. In a browser, `sessionStorage` is a reasonable choice; `localStorage`
   * is deliberately NOT the default because it survives tab close and is
   * readable by any script on the origin.
   *
   * Note the DPoP private key is never stored anywhere regardless of this
   * setting — a persisted session id alone is useless without it, which is the
   * entire point of DPoP binding.
   */
  storage?: SessionStorageLike;
  /** Override for testing or non-global fetch implementations. */
  fetch?: typeof globalThis.fetch;
  /** Explicit wasm bytes/URL. Only needed where auto-detection fails. */
  wasm?: BufferSource | URL | string;
}

export interface SessionStorageLike {
  get(): string | null;
  set(sessionId: string | null): void;
}

export interface AuthorizeOptions {
  /**
   * RFC 8707 resource indicator: the one resource server (API) the access
   * token is for, exactly as that API's verifier names its own audience.
   * Omit it for a first-party token, which only BroAuth's own endpoints accept.
   */
  resource?: string;
  /** `client_id` from dynamic client registration. */
  clientId: string;
  /** Must exactly match one registered for the client. */
  redirectUri: string;
  /** Defaults to `openid`. */
  scope?: string;
}

export interface TokenSet {
  id_token: string;
  access_token: string;
  refresh_token?: string;
  token_type: string;
  expires_in?: number;
}

export class BroauthError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = "BroauthError";
  }
}

/** Thrown when the account has TOTP enrolled and no code was supplied. */
export class TotpRequiredError extends BroauthError {
  constructor() {
    super("TOTP code required", 401, "totp_required");
    this.name = "TotpRequiredError";
  }
}

function memoryStorage(): SessionStorageLike {
  let value: string | null = null;
  return { get: () => value, set: (v) => void (value = v) };
}

let wasmReady: Promise<void> | null = null;

async function ensureWasm(explicit?: BufferSource | URL | string): Promise<void> {
  if (wasmReady) return wasmReady;
  wasmReady = (async () => {
    if (explicit !== undefined) {
      await init({ module_or_path: explicit as never });
      return;
    }
    // Node: read the vendored .wasm off disk. Browser/bundler: let
    // wasm-bindgen resolve it relative to the module URL.
    const isNode =
      typeof process !== "undefined" && process.versions?.node !== undefined;
    const url = new URL("../vendor/broauth_web_bg.wasm", import.meta.url);
    if (isNode) {
      const { readFile } = await import("node:fs/promises");
      await init({ module_or_path: await readFile(url) as never });
    } else {
      await init({ module_or_path: url as never });
    }
  })();
  return wasmReady;
}

export interface BroauthClient {
  /** Creates an account. Does not log in. */
  register(email: string, password: string): Promise<void>;
  /**
   * Performs a full OPAQUE login and binds the resulting session to a fresh
   * DPoP key held inside the wasm module.
   *
   * Throws {@link TotpRequiredError} if the account is TOTP-enrolled and no
   * code was given — call again with `totpCode`. The whole handshake is redone
   * on the retry because the server treats `login_id` as single-use; that is
   * correct, not a workaround.
   */
  login(email: string, password: string, totpCode?: string): Promise<void>;
  /** True once a session exists. */
  isAuthenticated(): boolean;
  /**
   * `fetch`, with the DPoP proof and Authorization header attached.
   *
   * Accepts a path (`/v1/me`) or an absolute URL on the issuer origin. Every
   * call mints a FRESH proof with a new `jti` — proofs are single-use
   * server-side, so reusing one would be rejected as a replay.
   */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /**
   * Completes the OIDC Authorization Code + PKCE flow for a registered
   * client and returns real tokens, using the session established by
   * {@link BroauthClient.login}.
   *
   * PKCE parameters, `state` and `nonce` are generated here and checked on
   * the way back, so a caller cannot forget them. The returned `id_token` is
   * signed by the FROST quorum; verify it against `/.well-known/jwks.json`
   * like any other OIDC issuer.
   */
  authorize(options: AuthorizeOptions): Promise<TokenSet>;
  /** Revokes the session server-side, then clears it locally. */
  logout(): Promise<void>;
  /** The opaque session identifier, if logged in. */
  sessionId(): string | null;
}

export async function createBroauthClient(
  options: BroauthOptions,
): Promise<BroauthClient> {
  await ensureWasm(options.wasm);

  const issuer = options.issuer.replace(/\/+$/, "");
  const issuerOrigin = new URL(issuer).origin;
  const storage = options.storage ?? memoryStorage();
  const doFetch = options.fetch ?? globalThis.fetch;
  if (typeof doFetch !== "function") {
    throw new Error("no fetch implementation available; pass options.fetch");
  }

  // One key per client instance, generated inside wasm and never extractable.
  let dpopKey: DpopKey = new DpopKey();
  // Separate key for OIDC-issued tokens - see `authorize()` for why sharing
  // one key with the login session is not merely untidy but fails outright.
  let tokenKey: DpopKey = new DpopKey();

  async function postJson(
    path: string,
    body: unknown,
    headers: Record<string, string> = {},
  ): Promise<any> {
    const res = await doFetch(`${issuer}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any = undefined;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      /* non-JSON error body */
    }
    if (!res.ok) {
      const code = parsed?.error_code;
      if (code === "totp_required") throw new TotpRequiredError();
      throw new BroauthError(
        parsed?.message ?? `${path} failed with HTTP ${res.status}`,
        res.status,
        code,
      );
    }
    return parsed;
  }

  async function register(email: string, password: string): Promise<void> {
    const start = register_start(password);
    const s1 = await postJson("/v1/auth/register/start", {
      email,
      opaque_message1: start.message1,
    });
    const finish = start.finish(password, s1.opaque_message2);
    await postJson("/v1/auth/register/finish", {
      registration_id: s1.registration_id,
      opaque_message3: finish.message3,
      device_pk: generate_device_public_key(),
      claims: {},
    });
  }

  async function login(
    email: string,
    password: string,
    totpCode?: string,
  ): Promise<void> {
    const start = login_start(password);
    const s1 = await postJson("/v1/auth/login/start", {
      email,
      opaque_message1: start.message1,
    });
    const finish = start.finish(password, s1.opaque_message2);

    // A fresh key per login: a new session must not inherit the DPoP binding
    // of a previous one.
    dpopKey = new DpopKey();
    const body: Record<string, unknown> = {
      login_id: s1.login_id,
      opaque_message3: finish.message3,
    };
    if (totpCode) body.totp_code = totpCode;

    const s2 = await postJson("/v1/auth/login/finish", body, {
      DPoP: dpopKey.create_proof("POST", `${issuer}/v1/auth/login/finish`),
    });
    storage.set(s2.session_id);
  }

  function authedFetch(path: string, requestInit: RequestInit = {}) {
    const sessionId = storage.get();
    if (!sessionId) {
      throw new BroauthError("not authenticated - call login() first", 401);
    }
    // The session token and its proof go to the issuer and nowhere else. This
    // was documented ("an absolute URL on the issuer origin") but never
    // enforced: `fetch("https://evil.example/")` sent both to that host
    // (test/origin.test.mjs). A path keeps being appended to the issuer, so an
    // issuer with a path prefix still works.
    let url: URL;
    try {
      url = path.startsWith("/") ? new URL(issuer + path) : new URL(path);
    } catch {
      throw new BroauthError(`not a path or an absolute URL: ${path}`, 0, "invalid_url");
    }
    if (url.origin !== issuerOrigin) {
      throw new BroauthError(
        `refusing to send the session to ${url.origin}: fetch() only calls the issuer (${issuerOrigin})`,
        0,
        "foreign_origin",
      );
    }
    const method = (requestInit.method ?? "GET").toUpperCase();
    // RFC 9449 `htu`: the absolute request URL without query or fragment. The
    // server rejects a bare path, which would bind the proof to no host.
    const proof = dpopKey.create_proof_with_ath(method, url.origin + url.pathname, sessionId);
    const headers = new Headers(requestInit.headers);
    headers.set("DPoP", proof);
    headers.set("Authorization", `DPoP ${sessionId}`);
    return doFetch(url.toString(), { ...requestInit, headers });
  }

  function b64url(bytes: Uint8Array): string {
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function randomB64(n: number): string {
    return b64url(crypto.getRandomValues(new Uint8Array(n)));
  }

  async function authorize(opts: AuthorizeOptions): Promise<TokenSet> {
    const sessionId = storage.get();
    if (!sessionId) {
      throw new BroauthError("not authenticated - call login() first", 401);
    }
    const verifier = randomB64(64);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(verifier),
    );
    const challenge = b64url(new Uint8Array(digest));
    const state = randomB64(16);
    const nonce = randomB64(16);
    const query =
      `response_type=code&client_id=${encodeURIComponent(opts.clientId)}` +
      `&redirect_uri=${encodeURIComponent(opts.redirectUri)}` +
      `&scope=${encodeURIComponent(opts.scope ?? "openid")}` +
      `&state=${state}&nonce=${nonce}` +
      `&code_challenge=${challenge}&code_challenge_method=S256` +
      (opts.resource ? `&resource=${encodeURIComponent(opts.resource)}` : "");

    // 1. Establish the browser-session cookie for this authorization request.
    const complete = await doFetch(`${issuer}/v1/oidc/authorize/complete?${query}`, {
      method: "POST",
      redirect: "manual",
      headers: {
        DPoP: dpopKey.create_proof_with_ath(
          "POST",
          `${issuer}/v1/oidc/authorize/complete`,
          sessionId,
        ),
        Authorization: `DPoP ${sessionId}`,
      },
    });
    const setCookie = complete.headers.get("set-cookie");
    if (!setCookie) {
      throw new BroauthError(
        `authorize/complete did not establish a session (HTTP ${complete.status})`,
        complete.status,
      );
    }
    const cookie = setCookie.split(";")[0];

    // 2. Follow the authorization request as the browser would; the redirect
    //    back to the relying party carries the code.
    const redirected = await doFetch(`${issuer}/v1/oidc/authorize?${query}`, {
      redirect: "manual",
      headers: { Cookie: cookie },
    });
    const location = redirected.headers.get("location");
    if (!location) {
      throw new BroauthError(
        `authorize did not redirect (HTTP ${redirected.status})`,
        redirected.status,
      );
    }
    const back = new URL(location);
    const returnedState = back.searchParams.get("state");
    if (returnedState !== state) {
      // Never exchange a code that came back under a state we did not send.
      throw new BroauthError("state mismatch on the authorization response", 400);
    }
    const code = back.searchParams.get("code");
    if (!code) {
      throw new BroauthError(
        `no authorization code returned: ${back.searchParams.get("error") ?? "unknown"}`,
        400,
      );
    }

    // 3. Exchange the code.
    //
    // A DEDICATED key, not the login session's. `sessions` carries
    //   CREATE UNIQUE INDEX idx_sessions_dpop_jkt ON sessions (dpop_jkt)
    //     WHERE revoked_at IS NULL
    // so the OIDC access token — which is its own session row — cannot share
    // a `jkt` with the still-live interactive login session. Reusing the key
    // makes the exchange fail with a bare 500 after the FROST ceremony has
    // already succeeded. The key is retained on the client so the returned
    // tokens remain usable for refresh.
    tokenKey = new DpopKey();
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: opts.redirectUri,
      client_id: opts.clientId,
      code_verifier: verifier,
    });
    const tokenRes = await doFetch(`${issuer}/v1/oidc/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        DPoP: tokenKey.create_proof("POST", `${issuer}/v1/oidc/token`),
      },
      body,
    });
    const tokens = await tokenRes.json().catch(() => undefined);
    if (!tokenRes.ok) {
      throw new BroauthError(
        (tokens as any)?.message ?? `token exchange failed (HTTP ${tokenRes.status})`,
        tokenRes.status,
        (tokens as any)?.error_code,
      );
    }
    return tokens as TokenSet;
  }

  return {
    register,
    login,
    authorize,
    isAuthenticated: () => storage.get() !== null,
    sessionId: () => storage.get(),
    fetch: async (path, requestInit) => authedFetch(path, requestInit),
    async logout() {
      if (storage.get()) {
        await authedFetch("/v1/token/revoke", { method: "POST" });
      }
      storage.set(null);
    },
  };
}

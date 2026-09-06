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
  const storage = options.storage ?? memoryStorage();
  const doFetch = options.fetch ?? globalThis.fetch;
  if (typeof doFetch !== "function") {
    throw new Error("no fetch implementation available; pass options.fetch");
  }

  // One key per client instance, generated inside wasm and never extractable.
  let dpopKey: DpopKey = new DpopKey();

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
      DPoP: dpopKey.create_proof("POST", "/v1/auth/login/finish"),
    });
    storage.set(s2.session_id);
  }

  function authedFetch(path: string, requestInit: RequestInit = {}) {
    const sessionId = storage.get();
    if (!sessionId) {
      throw new BroauthError("not authenticated - call login() first", 401);
    }
    const url = path.startsWith("http") ? new URL(path) : new URL(issuer + path);
    const method = (requestInit.method ?? "GET").toUpperCase();
    // `htu` is the bare path: the server accepts that form deliberately, and
    // it keeps the proof valid behind a proxy that rewrites the origin.
    const proof = dpopKey.create_proof_with_ath(method, url.pathname, sessionId);
    const headers = new Headers(requestInit.headers);
    headers.set("DPoP", proof);
    headers.set("Authorization", `DPoP ${sessionId}`);
    return doFetch(url.toString(), { ...requestInit, headers });
  }

  return {
    register,
    login,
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

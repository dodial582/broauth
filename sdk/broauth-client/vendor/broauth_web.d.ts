/* tslint:disable */
/* eslint-disable */

/**
 * A fresh Ed25519 keypair generated in-browser and held only in this wasm
 * module's own memory for the page's lifetime - never persisted, never
 * sent anywhere except as a public key embedded in a DPoP proof's `jwk`
 * header claim.
 */
export class DpopKey {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Builds a real RFC 9449 DPoP proof via `broauth_token::create_dpop_proof`
     * - the same construction the server's `verify_dpop_proof` checks
     * against, not a separate reimplementation.
     */
    create_proof(htm: string, htu: string): string;
    /**
     * Same as `create_proof`, but binds the proof's `ath` claim to
     * `token` (`base64url(SHA-256(token))`, via
     * `broauth_token::create_dpop_proof_with_ath` - the one true way to
     * compute it, shared with the server's own verification so neither
     * side can drift). Required for every `AuthenticatedSession`-protected
     * endpoint since release blocker 1/`docs/DESIGN_DELTA.md` item 114 -
     * this method didn't exist when that fix shipped, which is why this
     * login page's own `/v1/oidc/authorize/complete` call kept using the
     * plain `create_proof` above and silently broke (live-discovered via
     * a real browser run, `docs/DESIGN_DELTA.md` item 117).
     */
    create_proof_with_ath(htm: string, htu: string, token: string): string;
    /**
     * Loads an EXISTING key from a base64url 32-byte seed.
     *
     * Only the admin console needs this: an admin credential is bound to one
     * specific `jkt`, so proofs must be signed by that exact key rather than
     * a freshly generated one. The login page never calls it.
     *
     * This is an import, not an export. There is still no way to get a
     * private key back out of this module, so the property that matters — a
     * page cannot leak the key it is using — is unchanged.
     */
    static fromSeed(seed_b64: string): DpopKey;
    constructor();
}

export class LoginFinish {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly message3: string;
}

export class LoginStart {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Consumes this handle - see `RegistrationStart::finish`. Note this
     * can fail for a wrong password *without ever producing a message3*
     * (`broauth-opaque`'s own envelope-open check) - the JS caller must
     * treat an `Err` here as "login failed," not attempt to send anything
     * to the server.
     */
    finish(password: string, message2_b64: string): LoginFinish;
    readonly message1: string;
}

export class RegistrationFinish {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly message3: string;
}

export class RegistrationStart {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Consumes this handle - matching `broauth-opaque`'s own one-shot
     * `ClientRegistration::finish(self, ...)`, not something the JS side
     * can call twice.
     */
    finish(password: string, message2_b64: string): RegistrationFinish;
    readonly message1: string;
}

/**
 * A throwaway Ed25519 public key for `register/finish`'s required
 * `device_pk` field. Nothing in the OIDC login flow this page drives
 * needs the matching private key again afterward, so it is generated and
 * immediately discarded rather than persisted anywhere.
 */
export function generate_device_public_key(): string;

export function login_start(password: string): LoginStart;

export function register_start(password: string): RegistrationStart;

/**
 * Without this, a Rust panic inside the wasm module surfaces to the
 * browser only as an opaque `RuntimeError: unreachable` with no message -
 * exactly what happened diagnosing a real bug found by an actual browser
 * run (docs/DESIGN_DELTA.md). `#[wasm_bindgen(start)]` runs this once,
 * automatically, right after the module initializes.
 */
export function set_panic_hook(): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_dpopkey_free: (a: number, b: number) => void;
    readonly __wbg_loginfinish_free: (a: number, b: number) => void;
    readonly __wbg_loginstart_free: (a: number, b: number) => void;
    readonly __wbg_registrationfinish_free: (a: number, b: number) => void;
    readonly __wbg_registrationstart_free: (a: number, b: number) => void;
    readonly dpopkey_create_proof: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly dpopkey_create_proof_with_ath: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly dpopkey_fromSeed: (a: number, b: number) => [number, number, number];
    readonly dpopkey_generate: () => number;
    readonly generate_device_public_key: () => [number, number];
    readonly login_start: (a: number, b: number) => [number, number, number];
    readonly loginfinish_message3: (a: number) => [number, number];
    readonly loginstart_finish: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly loginstart_message1: (a: number) => [number, number];
    readonly register_start: (a: number, b: number) => [number, number, number];
    readonly registrationfinish_message3: (a: number) => [number, number];
    readonly registrationstart_finish: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly registrationstart_message1: (a: number) => [number, number];
    readonly set_panic_hook: () => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;

/**
 * The callback forms of crypto.pbkdf2, crypto.sign and crypto.verify on Web Crypto.
 *
 * Node runs those on its thread pool. The synchronous pure-JS code (crypto-rsa/ec/ed25519.ts,
 * pbkdf2Sync) would block the box instead: Payload's 600,000-iteration PBKDF2 takes seconds in
 * JS and tens of milliseconds in crypto.subtle. So a callback form runs on crypto.subtle where
 * the operation maps onto it, and falls back to the JS code where it doesn't (MD5, PSS with
 * automatic salt length, no crypto.subtle outside a secure context) or where the engine refuses
 * it (an Ed25519 key in an engine without Ed25519, say). The synchronous forms stay on JS: Web
 * Crypto is asynchronous only.
 *
 * The callback runs:
 * - once, on a microtask after the result is known, so a throw in it is an uncaught exception
 *   as before and never reaches the promise chain (and so never triggers the JS fallback);
 * - in the async context (AsyncLocalStorage stores) of the call;
 * - while the run counts it as pending work, so a program with nothing else to do waits for it.
 */
import type { ActivityTracker } from './activity.js';
import { bindToFrame } from './async-context.js';
import type { DigestAlgo } from './crypto-hash.js';
import type { KeyObject } from './crypto-keys.js';

/**
 * Which implementation callback forms use. `auto`: Web Crypto where it applies, else (or when it
 * fails) JS. `js`: JS only. `subtle`: Web Crypto where it applies, and its failures are reported
 * rather than retried in JS, so a test can prove the Web Crypto path ran.
 */
export type CryptoBackend = 'auto' | 'js' | 'subtle';

let backend: CryptoBackend = 'auto';

/** For tests: force the callback forms onto one implementation. Returns the previous setting. */
export function setCryptoBackendForTests(next: CryptoBackend): CryptoBackend {
	const prev = backend;
	backend = next;
	return prev;
}

/** The realm's SubtleCrypto (read on every call, so a test can spy on it), unless JS is forced. */
export function subtleCrypto(): SubtleCrypto | null {
	if (backend === 'js') return null;
	const subtle = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
	return subtle && typeof subtle.sign === 'function' ? subtle : null;
}

/** Web Crypto's name for a digest; MD5 has none. */
export function webCryptoHash(algo: DigestAlgo): string | null {
	switch (algo) {
		case 'sha1': return 'SHA-1';
		case 'sha256': return 'SHA-256';
		case 'sha384': return 'SHA-384';
		case 'sha512': return 'SHA-512';
		default: return null;
	}
}

/** Imported CryptoKeys, per KeyObject and per use/algorithm: importing costs more than an Ed25519 signature. */
const keyCache = new WeakMap<KeyObject, Map<string, Promise<CryptoKey>>>();

export function cachedKey(owner: KeyObject, id: string, importKey: () => Promise<CryptoKey>): Promise<CryptoKey> {
	let byId = keyCache.get(owner);
	if (!byId) keyCache.set(owner, (byId = new Map()));
	let key = byId.get(id);
	if (!key) {
		// A refusal is cached too: an engine without Ed25519 keeps refusing, and the JS path answers.
		key = importKey();
		key.catch(() => {});
		byId.set(id, key);
	}
	return key;
}

export type Callback<T> = (err: Error | null, result?: T) => void;

/**
 * Run a callback-form operation. `viaSubtle` is null when Web Crypto does not apply (the JS code
 * then runs now, as it always has); otherwise its promise is used, and if it fails the JS code
 * runs instead (in `auto`). `viaJs` throws Node's error for anything that cannot be done.
 */
export function runCallback<T>(
	callback: Callback<T>,
	activity: ActivityTracker | undefined,
	viaSubtle: (() => Promise<T>) | null,
	viaJs: () => T,
): void {
	const cb = bindToFrame(callback);
	const done = activity?.begin();
	let delivered = false;
	const deliver = (err: Error | null, result?: T) => {
		if (delivered) return;
		delivered = true;
		queueMicrotask(() => {
			try {
				if (err) cb(err);
				else cb(null, result);
			} finally {
				done?.();
			}
		});
	};
	const js = () => {
		let result: T;
		try {
			result = viaJs();
		} catch (err) {
			deliver(err as Error);
			return;
		}
		deliver(null, result);
	};
	const fail = (err: unknown) => {
		if (backend === 'subtle') deliver(err instanceof Error ? err : new Error(String(err)));
		else js();
	};
	if (!viaSubtle) {
		js();
		return;
	}
	let pending: Promise<T>;
	try {
		pending = viaSubtle();
	} catch (err) {
		fail(err);
		return;
	}
	pending.then((result) => deliver(null, result), fail);
}

/**
 * Node's KeyObject, createSecretKey, createPrivateKey and createPublicKey, synchronous as in Node.
 * Key material lives in a module-private WeakMap, not on the object, as Node keeps it in a native handle.
 */
import { Buffer } from './buffer.js';
import { encodePem, parsePem, type PemBlock } from './crypto-asn1.js';
import {
	asymmetricKeyDetails,
	isDecodeError,
	isPrivate,
	publicPart,
	readCertificate,
	readJwk,
	readPkcs1Private,
	readPkcs1Public,
	readPkcs8,
	readSec1,
	readSpki,
	writeJwk,
	writePkcs1Private,
	writePkcs1Public,
	writePkcs8,
	writeSec1,
	writeSpki,
	type AsymKey,
} from './crypto-key-codec.js';
import {
	b64urlEncode,
	bytesOf,
	decoderUnsupported,
	equalBytes,
	invalidArgType,
	invalidArgValue,
	isBinary,
	nodeError,
	unsupported,
} from './crypto-util.js';

/** `util.types.isKeyObject` checks this brand, so util.ts needn't import the crypto modules. */
const KEY_OBJECT_BRAND = Symbol.for('lifo.crypto.KeyObject');

export type KeyType = 'secret' | 'public' | 'private';

type KeyData = { type: 'secret'; bytes: Uint8Array } | { type: 'public' | 'private'; key: AsymKey };

/** Only this module can make one, so `new KeyObject(type, handle)` from a program fails as in Node. */
class KeyHandle {
	constructor(readonly data: KeyData) {}
}

const material = new WeakMap<KeyObject, KeyData>();

function dataOf(key: KeyObject): KeyData {
	const d = material.get(key);
	if (!d) throw invalidArgType('key', 'an instance of KeyObject', key);
	return d;
}

export function isCryptoKey(v: unknown): boolean {
	const CK = (globalThis as { CryptoKey?: new () => object }).CryptoKey;
	return typeof CK === 'function' && v instanceof CK;
}

interface ExportOptions {
	format?: string;
	type?: string;
	cipher?: string;
	passphrase?: unknown;
}

function incompatible(type: string, kind: string): Error {
	return nodeError(Error, 'ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS', `The selected key encoding ${type} can only be used for ${kind} keys.`);
}

const PEM_LABEL: Record<string, string> = {
	'public:pkcs1': 'RSA PUBLIC KEY',
	'public:spki': 'PUBLIC KEY',
	'private:pkcs1': 'RSA PRIVATE KEY',
	'private:pkcs8': 'PRIVATE KEY',
	'private:sec1': 'EC PRIVATE KEY',
};

function exportAsymmetric(type: 'public' | 'private', key: AsymKey, options: unknown): Buffer | string | Record<string, unknown> {
	if (typeof options !== 'object' || options === null) throw invalidArgType('options', 'of type object', options);
	const o = options as ExportOptions;
	if (o.format === 'jwk') return writeJwk(key, type === 'private');
	if (o.format !== 'pem' && o.format !== 'der') throw invalidArgValue('options.format', o.format);
	const types = type === 'public' ? ['pkcs1', 'spki'] : ['pkcs1', 'pkcs8', 'sec1'];
	if (typeof o.type !== 'string' || !types.includes(o.type)) throw invalidArgValue('options.type', o.type);
	if (o.type === 'pkcs1' && key.kind !== 'rsa') throw incompatible('pkcs1', 'RSA');
	if (o.type === 'sec1' && key.kind !== 'ec') throw incompatible('sec1', 'EC');
	if (type === 'private' && (o.cipher !== undefined || o.passphrase !== undefined)) {
		throw unsupported('Encrypting exported private keys (options.cipher/passphrase)');
	}
	let bytes: Uint8Array;
	if (type === 'public') bytes = o.type === 'pkcs1' ? writePkcs1Public(key) : writeSpki(key);
	else bytes = o.type === 'pkcs1' ? writePkcs1Private(key) : o.type === 'sec1' ? writeSec1(key) : writePkcs8(key);
	return o.format === 'der' ? Buffer.from(bytes) : encodePem(PEM_LABEL[`${type}:${o.type}`], bytes);
}

export class KeyObject {
	#type: KeyType;

	constructor(type: KeyType, handle: unknown) {
		if (type !== 'secret' && type !== 'public' && type !== 'private') {
			throw nodeError(TypeError, 'ERR_INVALID_ARG_VALUE', `The argument 'type' is invalid. Received '${String(type)}'`);
		}
		if (!(handle instanceof KeyHandle)) throw invalidArgType('handle', 'of type object', handle);
		this.#type = type;
		material.set(this, handle.data);
	}

	/**
	 * Node reads the key material out of a WebCrypto CryptoKey synchronously. A browser's (or the
	 * host's) WebCrypto only hands key material out through the async crypto.subtle.exportKey, so a
	 * synchronous shim cannot do this. It throws rather than guess.
	 */
	static from(key: unknown): KeyObject {
		if (!isCryptoKey(key)) throw invalidArgType('key', 'an instance of CryptoKey', key);
		throw nodeError(
			TypeError,
			'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM',
			"KeyObject.from(CryptoKey) is not supported by lifo's node:crypto: Web Crypto only exposes key material " +
				'asynchronously. Export the key with crypto.subtle.exportKey() and pass the result to createSecretKey(), ' +
				'createPrivateKey() or createPublicKey().',
		);
	}

	get type(): KeyType {
		return this.#type;
	}

	get symmetricKeySize(): number | undefined {
		const d = dataOf(this);
		return d.type === 'secret' ? d.bytes.length : undefined;
	}

	get asymmetricKeyType(): string | undefined {
		const d = dataOf(this);
		return d.type === 'secret' ? undefined : d.key.kind;
	}

	get asymmetricKeyDetails(): Record<string, unknown> | undefined {
		const d = dataOf(this);
		return d.type === 'secret' ? undefined : asymmetricKeyDetails(d.key);
	}

	export(options?: ExportOptions): Buffer | string | Record<string, unknown> {
		const d = dataOf(this);
		if (d.type !== 'secret') return exportAsymmetric(d.type, d.key, options);
		if (options !== undefined && (typeof options !== 'object' || options === null)) throw invalidArgType('options', 'of type object', options);
		const format = options?.format;
		if (format === undefined || format === 'buffer') return Buffer.from(d.bytes);
		if (format === 'jwk') return { kty: 'oct', k: b64urlEncode(d.bytes) };
		throw invalidArgValue('options.format', format, "must be one of: undefined, 'buffer', 'jwk'");
	}

	equals(other: unknown): boolean {
		if (!(other instanceof KeyObject)) throw invalidArgType('otherKeyObject', 'an instance of KeyObject', other);
		if (other.type !== this.type) return false;
		const a = dataOf(this);
		const b = dataOf(other);
		if (a.type === 'secret' || b.type === 'secret') return a.type === 'secret' && b.type === 'secret' && equalBytes(a.bytes, b.bytes);
		// Compare the key, not how it was encoded (a compressed EC point equals the uncompressed one).
		const plain = (k: AsymKey): AsymKey => (k.kind === 'ec' ? { ...k, compressed: false, omitPublic: false } : k);
		const canonical = (k: AsymKey) => (a.type === 'private' ? writePkcs8(plain(k)) : writeSpki(plain(k)));
		return equalBytes(canonical(a.key), canonical(b.key));
	}

	/** Node 23+ makes a CryptoKey synchronously; Web Crypto can only import keys asynchronously. */
	toCryptoKey(): never {
		throw unsupported('KeyObject#toCryptoKey() (Web Crypto imports keys asynchronously; use crypto.subtle.importKey())');
	}

	get [Symbol.toStringTag](): string {
		return 'KeyObject';
	}
}
Object.defineProperty(KeyObject.prototype, KEY_OBJECT_BRAND, { value: true });

class SecretKeyObject extends KeyObject {}
class AsymmetricKeyObject extends KeyObject {}
class PublicKeyObject extends AsymmetricKeyObject {}
class PrivateKeyObject extends AsymmetricKeyObject {}

function makeKey(data: KeyData): KeyObject {
	if (data.type === 'secret') return new SecretKeyObject('secret', new KeyHandle(data));
	return data.type === 'public' ? new PublicKeyObject('public', new KeyHandle(data)) : new PrivateKeyObject('private', new KeyHandle(data));
}

function invalidKeyObjectType(key: KeyObject, expected: string): Error {
	return nodeError(TypeError, 'ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE', `Invalid key object type ${key.type}, expected ${expected}.`);
}

/** The raw bytes of a secret KeyObject (createHmac takes one as its key). */
export function secretBytes(key: KeyObject, expected = 'secret'): Uint8Array {
	const d = dataOf(key);
	if (d.type !== 'secret') throw invalidKeyObjectType(key, expected);
	return d.bytes;
}

/** The material of a private (or, with `allowPublic`, public) KeyObject, for sign and verify. */
export function asymmetricOf(key: KeyObject, allowPublic: boolean): AsymKey {
	const d = dataOf(key);
	if (d.type === 'secret' || (d.type === 'public' && !allowPublic)) {
		throw invalidKeyObjectType(key, allowPublic ? 'private or public' : 'private');
	}
	return d.key;
}

export function createSecretKey(key: unknown, encoding?: string): KeyObject {
	let bytes: Uint8Array;
	if (typeof key === 'string') bytes = bytesOf(key, encoding);
	else if (isBinary(key)) bytes = bytesOf(key);
	else throw invalidArgType('key', 'an instance of ArrayBuffer, Buffer, TypedArray, or DataView', key);
	return makeKey({ type: 'secret', bytes: bytes.slice() });
}

// ── Asymmetric key input ──

const encryptedKey = () => unsupported('Encrypted private keys (passphrase-protected PEM or PKCS#8)');

/** Run a DER decoder, turning any malformation into the error Node gives for an undecodable key. */
function decode<T>(f: () => T): T {
	try {
		return f();
	} catch (e) {
		if (isDecodeError(e)) throw decoderUnsupported();
		throw e;
	}
}

/** Key from the first PEM block we understand; `wantPrivate` false also accepts public keys and certificates. */
function fromPem(text: string, wantPrivate: boolean): AsymKey {
	const blocks = parsePem(text);
	const privateReaders: Record<string, (b: PemBlock) => AsymKey> = {
		'PRIVATE KEY': (b) => readPkcs8(b.der),
		'RSA PRIVATE KEY': (b) => readPkcs1Private(b.der),
		'EC PRIVATE KEY': (b) => readSec1(b.der),
	};
	const publicReaders: Record<string, (b: PemBlock) => AsymKey> = {
		'PUBLIC KEY': (b) => readSpki(b.der),
		'RSA PUBLIC KEY': (b) => readPkcs1Public(b.der),
		CERTIFICATE: (b) => readCertificate(b.der),
	};
	for (const block of blocks) {
		if (block.label === 'ENCRYPTED PRIVATE KEY') throw encryptedKey();
		if (/ENCRYPTED/i.test(block.headers['Proc-Type'] ?? '')) throw encryptedKey();
		if (block.label === 'DSA PRIVATE KEY') throw unsupported('DSA keys');
		const reader = privateReaders[block.label] ?? (wantPrivate ? undefined : publicReaders[block.label]);
		if (reader) return decode(() => reader(block));
	}
	throw decoderUnsupported();
}

function fromDer(bytes: Uint8Array, type: unknown, wantPrivate: boolean): AsymKey {
	const types = wantPrivate ? ['pkcs1', 'pkcs8', 'sec1'] : ['pkcs1', 'spki', 'pkcs8', 'sec1'];
	if (typeof type !== 'string' || !types.includes(type)) throw invalidArgValue('options.type', type);
	return decode(() => {
		if (type === 'spki') return readSpki(bytes);
		if (type === 'pkcs8') return readPkcs8(bytes);
		if (type === 'sec1') return readSec1(bytes);
		if (wantPrivate) return readPkcs1Private(bytes);
		try {
			return readPkcs1Public(bytes);
		} catch {
			return readPkcs1Private(bytes);
		}
	});
}

function textOf(key: string | ArrayBuffer | ArrayBufferView): string {
	if (typeof key === 'string') return key;
	return Buffer.from(bytesOf(key)).toString('latin1');
}

/** Parse createPrivateKey/createPublicKey input (not KeyObjects) into key material. */
function parseKeyInput(input: unknown, wantPrivate: boolean, argError: () => Error): AsymKey {
	if (typeof input === 'string' || isBinary(input)) return fromPem(textOf(input), wantPrivate);
	if (typeof input !== 'object' || input === null) throw argError();
	const o = input as { key?: unknown; format?: unknown; type?: unknown; encoding?: string };
	const format = o.format ?? 'pem';
	if (format === 'jwk') return readJwk(o.key, wantPrivate || (typeof o.key === 'object' && o.key !== null && 'd' in o.key));
	if (format !== 'pem' && format !== 'der') throw invalidArgValue('options.format', format);
	const key = o.key;
	if (typeof key !== 'string' && !isBinary(key)) {
		throw invalidArgType('key.key', 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView', key);
	}
	if (format === 'pem') return fromPem(typeof key === 'string' ? key : textOf(key), wantPrivate);
	return fromDer(bytesOf(key, o.encoding), o.type, wantPrivate);
}

export function createPrivateKey(input: unknown): KeyObject {
	const argError = () =>
		invalidArgType('key', 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView', input);
	if (input instanceof KeyObject || isCryptoKey(input)) throw argError();
	const key = parseKeyInput(input, true, argError);
	if (!isPrivate(key)) throw decoderUnsupported();
	return makeKey({ type: 'private', key });
}

export function createPublicKey(input: unknown): KeyObject {
	const argError = () =>
		invalidArgType('key', 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, DataView, KeyObject, or CryptoKey', input);
	if (isCryptoKey(input)) return createPublicKey(KeyObject.from(input));
	if (input instanceof KeyObject) return makeKey({ type: 'public', key: publicPart(asymmetricOf(input, false)) });
	if (typeof input === 'object' && input !== null && (input as { key?: unknown }).key instanceof KeyObject) {
		return createPublicKey((input as { key: KeyObject }).key);
	}
	return makeKey({ type: 'public', key: publicPart(parseKeyInput(input, false, argError)) });
}

/** A private KeyObject from any input createPrivateKey takes, or a private KeyObject itself. */
export function privateKeyFrom(input: unknown): KeyObject {
	if (input instanceof KeyObject) return input;
	if (isCryptoKey(input)) return KeyObject.from(input);
	return createPrivateKey(input);
}

/** A KeyObject (public, or private to derive from) from any input createPublicKey takes. */
export function publicOrPrivateKeyFrom(input: unknown): KeyObject {
	if (input instanceof KeyObject) return input;
	if (isCryptoKey(input)) return KeyObject.from(input);
	return createPublicKey(input);
}

/**
 * Key generation is not implemented. These exist so that a program calling one gets an error that
 * names the missing feature, not "is not a function".
 */
function noKeygen(name: string): (...args: unknown[]) => never {
	return () => {
		throw unsupported(`crypto.${name}() (key generation; create keys elsewhere and load them with createPrivateKey())`);
	};
}
export const generateKeyPair = noKeygen('generateKeyPair');
export const generateKeyPairSync = noKeygen('generateKeyPairSync');
export const generateKey = noKeygen('generateKey');
export const generateKeySync = noKeygen('generateKeySync');

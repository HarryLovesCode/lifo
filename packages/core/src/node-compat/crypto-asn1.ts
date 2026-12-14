/**
 * The DER (ASN.1) and PEM encoding that key files use: just enough to read and write PKCS#1,
 * PKCS#8, SPKI, SEC1 and X.509 certificates. Parsing is strict (definite lengths, no trailing bytes),
 * and a parse error is a plain Error the key code turns into Node's decoder error.
 */
import { Buffer } from './buffer.js';
import { concatBytes } from './crypto-hash.js';
import { bigToBytes, bytesToBig } from './crypto-util.js';

export const TAG = {
	INTEGER: 0x02,
	BIT_STRING: 0x03,
	OCTET_STRING: 0x04,
	NULL: 0x05,
	OID: 0x06,
	SEQUENCE: 0x30,
} as const;

export interface Der {
	tag: number;
	/** The contents octets. */
	value: Uint8Array;
	/** The whole element, header included. */
	raw: Uint8Array;
}

export class DerError extends Error {}

function fail(msg: string): never {
	throw new DerError(msg);
}

/** Read one element at `offset`; returns it and the offset after it. */
function readAt(buf: Uint8Array, offset: number): { el: Der; next: number } {
	if (offset + 2 > buf.length) fail('truncated header');
	const tag = buf[offset];
	if ((tag & 0x1f) === 0x1f) fail('high tag numbers are not used in keys');
	let len = buf[offset + 1];
	let pos = offset + 2;
	if (len & 0x80) {
		const n = len & 0x7f;
		if (n === 0) fail('indefinite length is not DER');
		if (n > 4) fail('length too long');
		if (pos + n > buf.length) fail('truncated length');
		len = 0;
		for (let i = 0; i < n; i++) len = len * 256 + buf[pos + i];
		if (len < 0x80 || buf[pos] === 0) fail('non-minimal length');
		pos += n;
	}
	if (pos + len > buf.length) fail('truncated contents');
	return { el: { tag, value: buf.subarray(pos, pos + len), raw: buf.subarray(offset, pos + len) }, next: pos + len };
}

/** Parse exactly one element spanning all of `buf`. */
export function parseDer(buf: Uint8Array): Der {
	const { el, next } = readAt(buf, 0);
	if (next !== buf.length) fail('trailing data');
	return el;
}

/** The elements inside a constructed element. */
export function children(el: Der, tag: number = TAG.SEQUENCE): Der[] {
	if (el.tag !== tag) fail(`expected tag 0x${tag.toString(16)}, got 0x${el.tag.toString(16)}`);
	const out: Der[] = [];
	let pos = 0;
	while (pos < el.value.length) {
		const { el: child, next } = readAt(el.value, pos);
		out.push(child);
		pos = next;
	}
	return out;
}

export function expectTag(el: Der | undefined, tag: number): Der {
	if (!el || el.tag !== tag) fail(`expected tag 0x${tag.toString(16)}`);
	return el;
}

/** A non-negative INTEGER. */
export function readUint(el: Der | undefined): bigint {
	const v = expectTag(el, TAG.INTEGER).value;
	if (v.length === 0) fail('empty integer');
	if (v[0] & 0x80) fail('negative integer');
	if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) fail('non-minimal integer');
	return bytesToBig(v);
}

export function readOid(el: Der | undefined): string {
	const v = expectTag(el, TAG.OID).value;
	if (v.length === 0) fail('empty OID');
	const parts: number[] = [];
	let n = 0;
	for (let i = 0; i < v.length; i++) {
		n = n * 128 + (v[i] & 0x7f);
		if (!(v[i] & 0x80)) {
			parts.push(n);
			n = 0;
		} else if (i === v.length - 1) fail('truncated OID');
	}
	const first = parts[0] < 80 ? Math.floor(parts[0] / 40) : 2;
	return [first, parts[0] - first * 40, ...parts.slice(1)].join('.');
}

/** BIT STRING contents with no unused bits (as keys use). */
export function readBitString(el: Der | undefined): Uint8Array {
	const v = expectTag(el, TAG.BIT_STRING).value;
	if (v.length === 0 || v[0] !== 0) fail('bit string with unused bits');
	return v.subarray(1);
}

// ── Writing ──

export function encodeDer(tag: number, content: Uint8Array): Uint8Array {
	const len = content.length;
	let header: number[];
	if (len < 0x80) header = [tag, len];
	else {
		const lenBytes: number[] = [];
		for (let l = len; l > 0; l = Math.floor(l / 256)) lenBytes.unshift(l & 0xff);
		header = [tag, 0x80 | lenBytes.length, ...lenBytes];
	}
	const out = new Uint8Array(header.length + len);
	out.set(header);
	out.set(content, header.length);
	return out;
}

export const der = {
	seq: (...items: Uint8Array[]) => encodeDer(TAG.SEQUENCE, concatBytes(items)),
	uint(n: bigint): Uint8Array {
		const b = bigToBytes(n);
		return encodeDer(TAG.INTEGER, b[0] & 0x80 ? concatBytes([new Uint8Array([0]), b]) : b);
	},
	octets: (b: Uint8Array) => encodeDer(TAG.OCTET_STRING, b),
	bits: (b: Uint8Array) => encodeDer(TAG.BIT_STRING, concatBytes([new Uint8Array([0]), b])),
	null: () => new Uint8Array([TAG.NULL, 0]),
	oid(oid: string): Uint8Array {
		const parts = oid.split('.').map(Number);
		const bytes: number[] = [];
		const push = (n: number) => {
			const chunk = [n & 0x7f];
			for (n = Math.floor(n / 128); n > 0; n = Math.floor(n / 128)) chunk.unshift(0x80 | (n & 0x7f));
			bytes.push(...chunk);
		};
		push(parts[0] * 40 + parts[1]);
		for (const p of parts.slice(2)) push(p);
		return encodeDer(TAG.OID, new Uint8Array(bytes));
	},
	/** An explicitly tagged, constructed context-specific element: [n] { content }. */
	explicit: (n: number, content: Uint8Array) => encodeDer(0xa0 | n, content),
};

// ── PEM ──

export interface PemBlock {
	label: string;
	/** RFC 1421 headers (`Proc-Type: 4,ENCRYPTED` marks an OpenSSL-encrypted key). */
	headers: Record<string, string>;
	der: Uint8Array;
}

/** Every well-formed PEM block in the text, in order. Bad base64 in a block skips that block. */
export function parsePem(text: string): PemBlock[] {
	const out: PemBlock[] = [];
	const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
	for (let m = re.exec(text); m; m = re.exec(text)) {
		const headers: Record<string, string> = {};
		const bodyLines: string[] = [];
		for (const line of m[2].split(/\r?\n/)) {
			if (line.trim() === '') continue;
			const h = /^([A-Za-z-]+):\s*(.*)$/.exec(line.trim());
			if (h && bodyLines.length === 0) headers[h[1]] = h[2];
			else bodyLines.push(line.trim());
		}
		const b64 = bodyLines.join('');
		if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0 || b64.length === 0) continue;
		out.push({ label: m[1], headers, der: new Uint8Array(Buffer.from(b64, 'base64')) });
	}
	return out;
}

/** PEM as OpenSSL writes it: 64-column base64 and a trailing newline. */
export function encodePem(label: string, derBytes: Uint8Array): string {
	const b64 = Buffer.from(derBytes).toString('base64');
	const lines: string[] = [];
	for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
	return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

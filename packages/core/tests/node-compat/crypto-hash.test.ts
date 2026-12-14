import { describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import lifo, { createHash, createHmac, getHashes, hash, pbkdf2Sync } from '../../src/node-compat/crypto.js';

const rand = (n: number) => new Uint8Array(real.randomBytes(n));

describe('SHA-384', () => {
	it('matches the FIPS 180-4 example vectors', () => {
		expect(createHash('sha384').update('abc').digest('hex')).toBe(
			'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
		);
		expect(createHash('sha384').update('').digest('hex')).toBe(
			'38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b',
		);
		const twoBlock = 'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu';
		expect(createHash('sha384').update(twoBlock).digest('hex')).toBe(
			'09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039',
		);
	});

	it('matches Node at every length around the padding boundaries', () => {
		for (const len of [0, 1, 55, 56, 63, 64, 110, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1000]) {
			const data = rand(len);
			expect(createHash('sha384').update(data).digest('hex'), `len ${len}`).toBe(real.createHash('sha384').update(data).digest('hex'));
		}
	});

	it('matches Node for a large input fed in pieces', () => {
		const data = rand(300_000);
		const h = createHash('sha384');
		for (let i = 0; i < data.length; i += 7777) h.update(data.subarray(i, i + 7777));
		expect(h.digest('base64')).toBe(real.createHash('sha384').update(data).digest('base64'));
	});

	it('backs createHmac, pbkdf2Sync and hash()', () => {
		for (const keyLen of [0, 20, 128, 129, 300]) {
			const key = rand(keyLen);
			const data = rand(500);
			expect(createHmac('sha384', key).update(data).digest('hex')).toBe(real.createHmac('sha384', key).update(data).digest('hex'));
		}
		const salt = rand(16);
		expect(pbkdf2Sync('pw', salt, 50, 100, 'sha384').toString('hex')).toBe(real.pbkdf2Sync('pw', salt, 50, 100, 'sha384').toString('hex'));
		expect(hash('sha384', 'abc')).toBe(real.hash('sha384', 'abc'));
		expect(hash('sha384', 'abc', 'base64url')).toBe(real.hash('sha384', 'abc', 'base64url'));
		expect(getHashes()).toContain('sha384');
		expect(lifo.getHashes()).toContain('sha384');
	});
});

describe('digest names', () => {
	const aliases = [
		'sha384', 'SHA384', 'SHA-384', 'sha-384', 'RSA-SHA384', 'rsa-sha384', 'sha384WithRSAEncryption',
		'sha1', 'SHA-1', 'RSA-SHA1', 'sha1WithRSAEncryption', 'md5', 'MD5', 'RSA-MD5',
		'sha256', 'SHA-256', 'RSA-SHA256', 'sha256WithRSAEncryption', 'sha512', 'SHA-512', 'RSA-SHA512',
	];

	it('accepts the names Node accepts, with the same digests', () => {
		for (const name of aliases) {
			expect(createHash(name).update('x').digest('hex'), name).toBe(real.createHash(name).update('x').digest('hex'));
			expect(createHmac(name, 'k').update('x').digest('hex'), name).toBe(real.createHmac(name, 'k').update('x').digest('hex'));
		}
	});

	it('rejects names Node rejects and digests lifo does not implement', () => {
		for (const name of ['rsa-sha-256', 'ecdsa-with-SHA256', 'id-sha256', 'nope']) {
			expect(() => real.createHash(name)).toThrow();
			expect(() => createHash(name), name).toThrow(/Digest method not supported/);
			expect(() => createHmac(name, 'k'), name).toThrow(/Digest method not supported/);
		}
		// Node has these; lifo says plainly that it does not.
		for (const name of ['sha224', 'sha3-256', 'sha512-256']) expect(() => createHash(name), name).toThrow(/sha384/);
	});

	it('honours the input encoding of update()', () => {
		expect(createHash('sha256').update('616263', 'hex').digest('hex')).toBe(real.createHash('sha256').update('abc').digest('hex'));
		expect(createHmac('sha256', 'k').update('YWJj', 'base64').digest('hex')).toBe(real.createHmac('sha256', 'k').update('abc').digest('hex'));
	});
});

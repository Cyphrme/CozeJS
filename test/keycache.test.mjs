// Tests that Verify reuses a key's imported CryptoKey, but never after the key's alg or pub changed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

/**
countImports wraps crypto.subtle.importKey for one call of fn and returns how many keys fn imported.
@param   {function(): Promise<void>} fn
@returns {Promise<number>}
 */
async function countImports(fn) {
	const orig = crypto.subtle.importKey;
	let n = 0;
	crypto.subtle.importKey = function (...args) {
		n++;
		return orig.apply(this, args);
	};
	try {
		await fn();
	} finally {
		crypto.subtle.importKey = orig;
	}
	return n;
}

test('Verify imports a key once for repeated verifies', async () => {
	const k = await Coz.NewKey('ES256');
	const coz = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'cache', alg: 'ES256', tmb: k.tmb } }, k));
	const pub = { alg: k.alg, pub: k.pub, tmb: k.tmb };
	const n = await countImports(async () => {
		for (let i = 0; i < 5; i++) {
			assert.equal(await Coz.Verify(coz, pub), true);
		}
	});
	assert.equal(n, 1);
});

test('Verify shares one import between concurrent verifies', async () => {
	const k = await Coz.NewKey('ES256');
	const coz = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'cache', alg: 'ES256' } }, k));
	const pub = { alg: k.alg, pub: k.pub };
	const n = await countImports(async () => {
		const r = await Promise.all([1, 2, 3, 4].map(() => Coz.Verify(coz, pub)));
		assert.deepEqual(r, [true, true, true, true]);
	});
	assert.equal(n, 1);
});

test('a changed pub is imported again and never uses the stale CryptoKey', async () => {
	const a = await Coz.NewKey('ES256');
	const b = await Coz.NewKey('ES256');
	const cozA = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'a', alg: 'ES256' } }, a));
	const cozB = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'b', alg: 'ES256' } }, b));
	const key = { alg: 'ES256', pub: a.pub };
	assert.equal(await Coz.Verify(cozA, key), true);
	assert.equal(await Coz.Verify(cozB, key), false);

	key.pub = b.pub; // Same object, now b's key.
	const n = await countImports(async () => {
		assert.equal(await Coz.Verify(cozA, key), false, 'a must not verify under b');
		assert.equal(await Coz.Verify(cozB, key), true, 'b must verify under b');
	});
	assert.equal(n, 1);

	key.pub = a.pub; // And back.
	assert.equal(await Coz.Verify(cozA, key), true);
	assert.equal(await Coz.Verify(cozB, key), false);
});

test('a changed alg is imported again', async () => {
	const k256 = await Coz.NewKey('ES256');
	const k384 = await Coz.NewKey('ES384');
	const key = { alg: 'ES256', pub: k256.pub };
	const imported = await Coz.CryptoKey.FromCozKey(key, true);
	assert.equal(imported.algorithm.namedCurve, 'P-256');
	key.alg = 'ES384';
	key.pub = k384.pub;
	const reimported = await Coz.CryptoKey.FromCozKey(key, true);
	assert.equal(reimported.algorithm.namedCurve, 'P-384');
});

test('FromCozKey does not cache signing keys or failed imports', async () => {
	const k = await Coz.NewKey('ES256');
	const sign1 = await Coz.CryptoKey.FromCozKey(k);
	const sign2 = await Coz.CryptoKey.FromCozKey(k);
	assert.notEqual(sign1, sign2);
	assert.deepEqual(sign1.usages, ['sign']);

	const bad = { alg: 'ES256', pub: k.pub.slice(0, -2) + 'AA' }; // Off the curve.
	await assert.rejects(Coz.CryptoKey.FromCozKey(bad, true));
	await assert.rejects(Coz.CryptoKey.FromCozKey(bad, true));
	bad.pub = k.pub;
	assert.deepEqual((await Coz.CryptoKey.FromCozKey(bad, true)).usages, ['verify']);
});

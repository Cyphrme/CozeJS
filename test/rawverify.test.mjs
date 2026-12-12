// Tests that Verify checks the exact signed bytes of the raw coz string, as Go's VerifyCoz does.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const key = await Coz.NewKey('ES256');
const pub = { alg: key.alg, pub: key.pub, tmb: key.tmb };

// Pay with a non-canonical number, non-sorted names, and an escape.  Go signs
// these bytes (compacted) as written.
const pay = '{"b":2,"a":1.0,"e":"\\u00e9","n":1e2}';
const sig = await Coz.SignPayRaw(pay, key);

// coz builds a raw coz string from raw pay text.
const coz = (p, s = sig) => `{"pay":${p},"sig":"${s}"}`;

test('Verify rejects a coz that is not a string', async () => {
	await assert.rejects(Coz.Verify({ pay: JSON.parse(pay), sig }, pub), TypeError);
});

test('Verify checks the exact signed bytes, ignoring only whitespace', async () => {
	assert.equal(await Coz.Verify(coz(pay), pub), true);
	assert.equal(await Coz.Verify(coz('{ "b" : 2,\n "a":1.0, "e":"\\u00e9", "n":1e2 }'), pub), true);
	assert.equal(await Coz.Verify(coz(pay.replace('1.0', '1')), pub), false, 'number spelling');
	assert.equal(await Coz.Verify(coz(pay.replace('1e2', '100')), pub), false, 'number spelling');
	assert.equal(await Coz.Verify(coz('{"a":1.0,"b":2,"e":"\\u00e9","n":1e2}'), pub), false, 'name order');
	assert.equal(await Coz.Verify(coz(pay.replace('\\u00e9', 'é')), pub), false, 'escape form');
});

test('Verify rejects duplicates and invalid UTF-8', async () => {
	await assert.rejects(Coz.Verify(coz('{"a":1,"a":2}'), pub), /duplicate field "a"/);
	await assert.rejects(Coz.Verify(coz('{"x":{"y":1,"y":2}}'), pub), /duplicate field "y"/);
	await assert.rejects(Coz.Verify(`{"pay":{"a":1},"sig":"${sig}","pay":{"a":2}}`, pub), /duplicate field "pay"/);
	await assert.rejects(Coz.Verify(coz('{"a":"\\ud800"}'), pub), /surrogate/);
	await assert.rejects(Coz.Verify(coz('{"a":"\ud800"}'), pub), /invalid UTF-8/);
});

test('Verify rejects a missing or non object pay and returns false for a missing sig', async () => {
	await assert.rejects(Coz.Verify(`{"sig":"${sig}"}`, pub), /missing pay/);
	await assert.rejects(Coz.Verify(coz('"x"'), pub), /must be an object/);
	assert.equal(await Coz.Verify(coz('null'), pub), false, 'Go treats null pay as an empty pay');
	assert.equal(await Coz.Verify(`{"pay":${pay}}`, pub), false);
});

test('Verify counts raw pay bytes, whitespace included, toward RVK_MAX_SIZE', async () => {
	const p = `{"alg":"ES256","rvk":1, "m":"${' '.repeat(Coz.RVK_MAX_SIZE)}"}`;
	await assert.rejects(Coz.Verify(coz(p), pub), /RVK_MAX_SIZE/);
});

test('Signed objects verify once serialized', async () => {
	const c = await Coz.SignCozRaw({ pay: { msg: 'hi', now: 1, n: 1.5 } }, key);
	assert.equal(await Coz.Verify(JSON.stringify(c), pub), true);
});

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

test('repeated and concurrent verifies import a key once', async () => {
	const k = await Coz.NewKey('ES256');
	const coz = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'cache', alg: 'ES256' } }, k));
	const pub = { alg: k.alg, pub: k.pub };
	const n = await countImports(async () => {
		assert.equal(await Coz.Verify(coz, pub), true);
		assert.equal(await Coz.Verify(coz, pub), true);
		assert.deepEqual(await Promise.all([1, 2, 3].map(() => Coz.Verify(coz, pub))), [true, true, true]);
	});
	assert.equal(n, 1);
});

test('a changed pub re-imports and never uses the stale key', async () => {
	const a = await Coz.NewKey('ES256');
	const b = await Coz.NewKey('ES256');
	const cozA = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'a', alg: 'ES256' } }, a));
	const cozB = JSON.stringify(await Coz.SignCozRaw({ pay: { msg: 'b', alg: 'ES256' } }, b));
	const key = { alg: 'ES256', pub: a.pub };
	assert.equal(await Coz.Verify(cozA, key), true);

	key.pub = b.pub; // Same object, now b's key.
	const n = await countImports(async () => {
		assert.equal(await Coz.Verify(cozA, key), false);
		assert.equal(await Coz.Verify(cozB, key), true);
	});
	assert.equal(n, 1);
});

test('a changed pub or tmb is never checked against a stale thumbprint', async () => {
	const a = await Coz.NewKey('ES256');
	const b = await Coz.NewKey('ES256');
	const cozA = JSON.stringify(await Coz.Sign({ pay: { msg: 'a' } }, a));
	const cozB = JSON.stringify(await Coz.Sign({ pay: { msg: 'b' } }, b));
	const key = { alg: 'ES256', pub: a.pub };
	assert.equal(await Coz.Verify(cozA, key), true);
	assert.equal(await Coz.Verify(cozA, key), true); // Cached.

	key.pub = b.pub; // Same object, now b's key.
	await assert.rejects(Coz.Verify(cozA, key), /tmb mismatch/); // pay.tmb is a's.
	assert.equal(await Coz.Verify(cozB, key), true);

	key.tmb = a.tmb; // Claims a's thumbprint with b's pub.
	await assert.rejects(Coz.Verify(cozB, key), /does not match its pub/);
});

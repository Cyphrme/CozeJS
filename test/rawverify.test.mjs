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

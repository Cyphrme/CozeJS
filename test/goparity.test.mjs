// Tests Go parity for null coz members, raw Meta, and the coz members key, can, cad, and czd.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

// GoldenKey and GoldenCoz from Go Coz.
const key = {
	alg: 'ES256',
	pub: '2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g',
	tmb: 'U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg',
};
const pay = '{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}';
const sig = '6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA';
const golden = `{"pay":${pay},"sig":"${sig}"}`;

// withMember returns the golden coz with member text added.
const withMember = (m) => `{"pay":${pay},${m},"sig":"${sig}"}`;

test('Verify and Meta reject a null pay, key, can, cad, czd, or sig, as Go does', async () => {
	for (const f of ['pay', 'cad', 'czd', 'sig']) {
		const m = { pay, sig: `"${sig}"`, [f]: 'null' };
		const c = '{' + Object.entries(m).map(([k, v]) => `"${k}":${v}`).join(',') + '}';
		await assert.rejects(Coz.Verify(c, key), { message: `Coz: ${f} must not be null` });
		await assert.rejects(Coz.Meta(c), { message: `Coz: ${f} must not be null` });
	}
	// A null key or can errors, like Go; so does a null key.prv, pub, or tmb.
	for (const m of ['"key":null', '"can":null']) {
		await assert.rejects(Coz.Verify(withMember(m), key));
		await assert.rejects(Coz.Meta(withMember(m)));
	}
	for (const f of ['prv', 'pub', 'tmb']) {
		await assert.rejects(Coz.Verify(withMember(`"key":{"${f}":null}`), key), { message: `Coz: key.${f} must be a b64ut string` });
	}
});

test('Meta rejects an object, as Go does', async () => {
	await assert.rejects(Coz.Meta(JSON.parse(golden)), TypeError);
});

test('Meta takes the cad of the compact raw pay, matching Verify', async () => {
	const k = await Coz.NewKey('ES256');
	const p = '{ "b": 2, "a": 1.0, "alg": "ES256" }';
	const s = await Coz.SignPayRaw('{"b":2,"a":1.0,"alg":"ES256"}', k);
	const c = `{"pay":${p},"sig":"${s}"}`;
	assert.equal(await Coz.Verify(c, k), true);
	const meta = await Coz.Meta(c);
	assert.equal(meta.cad, await Coz.ArrayBufferTo64ut(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('{"b":2,"a":1.0,"alg":"ES256"}'))));
	assert.deepEqual(meta.can, ['b', 'a', 'alg']);
});

test('Meta of GoldenCoz matches Go', async () => {
	const meta = await Coz.Meta(golden);
	assert.equal(meta.cad, 'XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU');
	assert.equal(meta.czd, 'pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI');
});

test('Verify and Meta check member types like Go Coz.UnmarshalJSON', async () => {
	for (const f of [Coz.Verify.bind(null), (c) => Coz.Meta(c)]) {
		// Wrong types or bad b64ut are errors.
		await assert.rejects(f(withMember('"cad":5'), key));
		await assert.rejects(f(withMember('"cad":"A+B"'), key));
		await assert.rejects(f(withMember('"czd":"bogus"'), key));
		await assert.rejects(f(withMember('"can":"x"'), key));
		await assert.rejects(f(withMember('"can":[1]'), key));
		await assert.rejects(f(withMember('"can":[null]'), key));
		await assert.rejects(f(withMember('"cad":""'), key));
		await assert.rejects(f(withMember('"czd":""'), key));
		await assert.rejects(f(withMember('"key":5'), key));
		await assert.rejects(f(withMember(`"key":{"alg":"ES256","pub":"${key.pub}","tmb":"AA"}`), key), /not consistent/);
		await assert.rejects(f(`{"pay":${pay},"sig":""}`, key));
		for (const m of ['"key":{"alg":""}', '"key":{"prv":""}', '"key":{"tmb":""}', '"key":{"pub":""}']) {
			await assert.rejects(f(withMember(m), key));
		}
		// Valid members are ignored as in Go: a can that doesn't match pay, an empty can,
		// and a key without alg is data, so it is only type checked.
		const ok = [withMember('"can":["zzz"]'), withMember('"can":[]'), withMember('"key":{}'),
			withMember('"key":{"tmb":"AA"}'), withMember(`"key":${JSON.stringify(key)}`), withMember('"CAD":5')];
		for (const c of ok) {
			await f(c, key);
		}
	}
	await assert.rejects(Coz.Verify(withMember('"cad":"AA"'), key), /cad .* does not match/);
});

test('Meta copies pay now and typ as written, even if "" or 0', async () => {
	for (const [p, want] of [
		['{"alg":"ES256","typ":""}', { typ: '' }],
		['{"alg":"ES256","now":0}', { now: 0 }],
	]) {
		const meta = await Coz.Meta(`{"pay":${p},"sig":"${sig}"}`);
		for (const [f, v] of Object.entries(want)) {
			assert.ok(f in meta, p + ': ' + f + ' missing');
			assert.equal(meta[f], v, p + ': ' + f);
		}
	}
	// Missing fields stay missing.
	const meta = await Coz.Meta(`{"pay":{"alg":"ES256"},"sig":"${sig}"}`);
	for (const f of ['now', 'tmb', 'typ']) {
		assert.ok(!(f in meta), f + ' should be missing');
	}
});

test('Meta and Verify reject a null typ and a null or empty alg or tmb', async () => {
	for (const [p, ok] of [
		['{"alg":null}', false],
		['{"alg":""}', false],
		['{"alg":"ES256","tmb":null}', false],
		['{"alg":"ES256","tmb":""}', false],
		['{"alg":"ES256","typ":null}', false],
		['{"alg":"ES256","typ":""}', true],
	]) {
		const c = `{"pay":${p},"sig":"${sig}"}`;
		for (const f of [() => Coz.Meta(c, 'ES256'), () => Coz.Verify(c, key)]) {
			if (ok) { await f(); } else { await assert.rejects(f(), p); }
		}
	}
});

test('Meta allows a missing sig and returns cad without czd, like Go', async () => {
	const meta = await Coz.Meta(`{"pay":${pay}}`);
	assert.equal(meta.cad, 'XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU');
	assert.ok(!('czd' in meta));
	assert.ok(!('sig' in meta));
});

test('Meta uses Go wording when pay is missing or no alg is given', async () => {
	await assert.rejects(Coz.Meta(`{"sig":"${sig}"}`), { message: 'Meta: missing pay' });
	await assert.rejects(Coz.Meta('{}', 'ES256'), { message: 'Meta: missing pay' });
	await assert.rejects(Coz.Verify(`{"sig":"${sig}"}`, key), /missing pay/);
	await assert.rejects(Coz.Meta(`{"pay":{},"sig":"${sig}"}`), { message: 'Meta: pay.alg or alg parameter must be set' });
});

test('MetaCozArray keeps only the Meta fields common to all cozies', async () => {
	const tmb = 'cLj8vsYtMBwYkzoFVZHBZo6SNL8wSdCIjCKAwXNuhOk';
	const c = (p, s = sig) => `{"pay":${p},"sig":"${s}"}`;
	const a = c(`{"msg":"1","alg":"ES256","now":1670950149,"tmb":"${tmb}","typ":"cyphr.me/msg/create"}`);
	const b = c(`{"msg":"2","alg":"ES256","now":1670950149,"tmb":"${tmb}","typ":"cyphr.me/msg/create"}`, tmb);
	const common = { alg: 'ES256', now: 1670950149, tmb, typ: 'cyphr.me/msg/create', can: ['msg', 'alg', 'now', 'tmb', 'typ'] };
	for (const [name, cozies, alg, want] of [
		['issue #4', [a, b, c(`{"msg":"3","alg":"ES256","now":1670950149,"tmb":"${tmb}","typ":"cyphr.me/msg/create"}`, key.tmb)], undefined, common],
		['differs', [a, c(`{"msg":"1","alg":"ES256","now":1,"typ":"other"}`)], undefined, { alg: 'ES256', sig }],
		['same coz', [a, a], undefined, await Coz.Meta(a)],
		['alg param', [c('{"msg":"1"}'), c('{"msg":"2"}')], 'ES256', { alg: 'ES256', can: ['msg'], sig }],
		['empty', [], undefined, {}],
	]) {
		assert.deepEqual(await Coz.MetaCozArray(cozies, alg), want, name);
	}
	await assert.rejects(Coz.MetaCozArray([a, `{"sig":"${sig}"}`]), { message: 'Meta: missing pay' });
	await assert.rejects(Coz.MetaCozArray(JSON.parse(a)), TypeError);
});

test('SignPayRaw rejects a non-object pay and a revoked key, as Go does', async () => {
	const k = await Coz.NewKey('ES256');
	for (const p of ['null', ' null ']) {
		await assert.rejects(Coz.SignPayRaw(p, k), { message: 'Coz: pay must not be null' });
	}
	for (const p of ['[]', '[1]', '"a"', '5', 'true', '   ']) {
		await assert.rejects(Coz.SignPayRaw(p, k), { message: 'Coz: pay must be an object' });
	}
	await assert.rejects(Coz.SignPayRaw('', k), { message: 'Coz: missing pay' });
	for (const p of ['{', '{"a":1', '{"a":1,}', '{"a":01}']) {
		await assert.rejects(Coz.SignPayRaw(p, k), /CheckJSON/);
	}
	await assert.rejects(Coz.SignPayRaw('{"a":1,"a":2}', k), { message: 'Coz: JSON duplicate field "a"' });
	await assert.rejects(Coz.SignPayRaw('{} {}', k), /invalid data after top-level value/);
	assert.equal(typeof await Coz.SignPayRaw(' {"a":1} ', k), 'string');
	for (const [p, m] of [['{"alg":1}', 'SignPayRaw: pay.alg must be a string'],
		['{"now":null}', /now value null is invalid/], ['{"alg":""}', 'SignPayRaw: pay.alg must not be empty'],
		['{"tmb":"!!"}', /Invalid character/], ['{"now":1.0}', /now value 1.0 is invalid/], ['{"dig":""}', 'SignPayRaw: pay.dig must not be empty']]) {
		await assert.rejects(Coz.SignPayRaw(p, k), typeof m === 'string' ? { message: m } : m);
	}
	const k2 = await Coz.NewKey('ES384');
	await assert.rejects(Coz.SignPayRaw('{"alg":"ES384"}', k),
		{ message: 'Coz: pay.alg "ES384" does not match key.alg "ES256"' });
	await assert.rejects(Coz.SignPayRaw(JSON.stringify({ tmb: k2.tmb }), k),
		{ message: `Coz: pay.tmb "${k2.tmb}" does not match key.tmb "${k.tmb}"` });
	for (const p of ['{}', '{"alg":"ES256"}', JSON.stringify({ tmb: k.tmb })]) {
		assert.equal(typeof await Coz.SignPayRaw(p, k), 'string');
	}
	await Coz.Revoke(k);
	for (const f of [() => Coz.SignPayRaw('{}', k), () => Coz.Sign({ pay: {} }, k),
		() => Coz.SignCozRaw({ pay: {} }, k)]) {
		await assert.rejects(f(), { message: 'Coz: key is revoked' });
	}
	assert.equal(await Coz.Verify(JSON.stringify(await Coz.Revoke(k)), k), true); // Re-revoke.
	assert.equal(await Coz.Valid(k), true);
});

test('Revoke sets now equal to rvk, as Go does', async () => {
	const k = await Coz.NewKey('ES256');
	const r = await Coz.Revoke(k);
	assert.equal(r.pay.now, r.pay.rvk);
	assert.equal(k.rvk, r.pay.rvk);
	assert.equal(await Coz.Verify(JSON.stringify(r), k), true);
});

// Checks the codes that the shared vectors don't reach.
test('errors carry their Coz code', async () => {
	const k = await Coz.NewKey('ES256');
	const other = await Coz.NewKey('ES256');
	const big = `{"pay":{"rvk":1,"m":"${'x'.repeat(Coz.RVK_MAX_SIZE)}"}}`;
	for (const [name, f, code] of [
		['revoked', () => Coz.SignPayRaw('{}', { ...k, rvk: 1 }), 'REVOKED'],
		['revoke size', () => Coz.Verify(big, k), 'REVOKE_SIZE'],
		['key', () => Coz.Thumbprint({ alg: 'ES256' }), 'KEY'],
		['key inconsistent', () => Coz.CheckConsistent({ ...k, pub: other.pub }), 'KEY_INCONSISTENT'],
		['tmb mismatch', () => Coz.CheckConsistent({ alg: 'ES256', pub: k.pub, tmb: other.tmb }), 'TMB_MISMATCH'],
		['unknown alg', async () => Coz.HashAlg('ES999'), 'UNKNOWN_ALG'],
		['type', async () => Coz.B64ToUint8Array('x'), 'TYPE'],
	]) {
		await assert.rejects(f(), { name: 'CozError', code }, name);
	}
});

// Tests that Revoke puts pub in pay for a classical key in Go's field order,
// and that RevokeWithKey attaches the public key without prv, like Go Coz.
test('Revoke pub and RevokeWithKey', async () => {
	const gk = { ...key, prv: 'bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA' };
	const r = await Coz.Revoke({ ...gk });
	assert.deepEqual(Object.keys(r.pay), ['alg', 'now', 'tmb', 'rvk', 'pub']);
	assert.equal(r.pay.pub, key.pub, 'pub');
	assert.deepEqual(Object.keys((await Coz.Revoke({ ...gk }, 'why')).pay), ['alg', 'now', 'tmb', 'rvk', 'msg', 'pub']);
	const w = await Coz.RevokeWithKey({ ...gk });
	assert.deepEqual(Object.keys(w), ['pay', 'key', 'sig'], "Go's order");
	assert.deepEqual(w.key, { alg: 'ES256', pub: key.pub, tmb: key.tmb });
	assert.equal(await Coz.Verify(JSON.stringify(w), w.key), true, 'Verify with attached key');
});

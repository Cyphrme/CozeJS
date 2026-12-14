// Checks CozJS against the Go-generated vectors in test/golden.json.
// See test/gen for how they are made.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as Coz from '../join.js';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.

const { vectors } = JSON.parse(readFileSync(new URL('./golden.json', import.meta.url), 'utf8'));

// WebCrypto digests only SHA-256/384/512, so vectors for algs hashing with
// anything else (SHA-224, SHAKE256) or unknown to alg.js are skipped for now.
const digestAlgs = ['ES256', 'ES384', 'ES512', 'Ed25519', 'Ed25519ph'];

/**
skipReason returns why vector v can't be checked yet, or false.
@param   {object}          v  Vector.
@returns {string|false}
*/
function skipReason(v) {
	if (!digestAlgs.includes(v.alg)) {
		return `${v.alg} is not supported by CozJS yet`;
	}
	if (Object.keys(v.coz.pay).length === 0) {
		return 'Meta does not support the empty coz yet';
	}
	return false;
}

for (const v of vectors) {
	test(`digests ${v.name}`, { skip: skipReason(v) }, async () => {
		assert.equal(await Coz.Thumbprint(v.key), v.tmb, 'tmb');
		const meta = await Coz.Meta(JSON.stringify(v.coz), v.alg);
		assert.deepEqual(meta.can, v.can, 'can');
		assert.equal(meta.cad, v.cad, 'cad');
		assert.equal(meta.czd, v.czd, 'czd');
	});
}

// ECDSA algs CozJS signs and verifies.  ES224 has no WebCrypto support.
const verifyAlgs = ['ES256', 'ES384', 'ES512'];

for (const v of vectors.filter(v => verifyAlgs.includes(v.alg))) {
	test(`verifies ${v.name}`, async () => {
		assert.equal(await Coz.Verify(JSON.stringify(v.coz), v.key), true);
	});
}

for (const alg of verifyAlgs) {
	test(`sign and verify ${alg}`, async () => {
		const v = vectors.find(v => v.alg === alg);
		const coz = await Coz.SignCozRaw({ pay: structuredClone(v.coz.pay) }, v.key);
		assert.equal(await Coz.Verify(JSON.stringify(coz), v.key), true);
	});
}

test('rejects v0.8 sig over pay instead of cad', async () => {
	const v = vectors.find(v => v.name === 'GoldenCoz');
	// Pre-1.0 CozJS signed pay directly; Coz 1.0 signs cad (Go Coz #71).
	const coz = { pay: v.coz.pay, sig: 'OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg' };
	assert.equal(await Coz.Verify(JSON.stringify(coz), v.key), false);
});

test('error codes match Go Coz', () => {
	const { codes } = JSON.parse(readFileSync(new URL('./errors.json', import.meta.url), 'utf8'));
	assert.deepEqual(Coz.Codes, codes.map((c) => c.code));
	assert.deepEqual(Coz.CodeMessages, Object.fromEntries(codes.map((c) => [c.code, c.message])));
});

const shared = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

/**
sharedOutcome runs shared case c and returns [outcome, absent, code], where outcome
is valid, invalid, error, ok, or skip for an alg this bundle doesn't support,
and code is the thrown error's code.
@param   {object}  c  Case.
@returns {Promise<[string, string[]|undefined, string|undefined]>}
*/
async function sharedOutcome(c) {
	try {
		Coz.SigImpl(c.key ? shared.keys[c.key].alg : 'ES256');
		let raw = c.coz;
		if (c.coz_b64ut !== undefined) {
			try {
				raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(c.coz_b64ut, 'base64url'));
			} catch (e) { // A JS string can't hold invalid UTF-8, so the decoder is where it fails.
				throw new Coz.CozError('JSON', e.message);
			}
		}
		if (c.op === 'verify') {
			return [await Coz.Verify(raw, shared.keys[c.key]) ? 'valid' : 'invalid'];
		}
		const meta = await Coz.Meta(raw);
		return ['ok', ['czd', 'key', 'sig'].filter((n) => meta[n] === undefined)];
	} catch (e) {
		return [e.message.startsWith('unsupported alg') ? 'skip' : 'error', undefined, e.code];
	}
}

for (const c of shared.cases) {
	test(`shared ${c.op} ${c.name}`, async (t) => {
		const [got, absent, code] = await sharedOutcome(c);
		if (got === 'skip') {
			t.skip('alg is not supported by this bundle');
			return;
		}
		assert.equal(got, c.want);
		// Vectors from older Coz versions have no code.
		if (c.code !== undefined) {
			assert.equal(code, c.code);
		}
		if (c.op === 'meta' && got === 'ok') {
			assert.deepEqual(absent, c.absent);
		}
	});
}

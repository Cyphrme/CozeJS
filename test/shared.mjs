// Runs the shared vectors in test/vectors.json against a CozJS bundle.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const shared = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

/**
RunShared registers a test for every shared case, run with bundle Coz. A case
for an alg that Coz doesn't support is skipped and named in the test output.
@param {object} Coz  A CozJS bundle, like ../join.js.
*/
export function RunShared(Coz) {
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
				t.skip(`${shared.keys[c.key]?.alg} is not supported by this bundle`);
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
}

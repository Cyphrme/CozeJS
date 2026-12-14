"use strict";

import { CozError } from './errors.js';
import * as Can from './canon.js'; // import as "Can" since func "Canon" will conflict in `coz.join.js`.
import * as Enum from './alg.js';
import * as CZK from './key.js';
import * as CTK from './cryptokey.js';
import { RawMembers, Compact } from './json.js';
import { SigImpl, Digest } from './algimpl.js';

export {
	Sign,
	SignPayRaw,
	SignCozRaw,
	Verify,
	VerifyPay,
	Meta,
	MetaCozArray,

	// Base conversion
	SToArrayBuffer,
	B64uToArrayBuffer,
	B64ToUint8Array,
	ArrayBufferTo64ut,

	// Helpers
	isEmpty,

	PayCanon,
	MaxSafeTimestamp,
	validateTimestamp,
	RVK_MAX_SIZE,
}

/**
@typedef {import('./typedef.js').Alg}            Alg
@typedef {import('./typedef.js').B64}            B64
@typedef {import('./typedef.js').Coz}            Coz
@typedef {import('./typedef.js').Pay}            Pay
@typedef {import('./typedef.js').Sig}            Sig
@typedef {import('./typedef.js').Key}            Key
@typedef {import('./typedef.js').Can}            Can
@typedef {import('./typedef.js').Meta}           Meta
@typedef {import('./typedef.js').VerifiedArray}  VerifiedArray
 */

// PayCanon is the standard coz.pay fields.
const PayCanon = ["alg", "now", "tmb", "typ"];


/**
Sign signs in place coz.pay.  It populates/replaces alg, tmb, and now using
the given private Coz key. Returns the same, but updated, coz.  The optional
canon is used to canonicalize pay before signing.  If needing a coz without
alg, tmb, or now, use SignCozRaw.

Sign and SignCozRaw assume that object has no duplicate fields since this is
disallowed in Javascript. Verify takes the raw coz string instead.
@param   {Coz}       coz        Object coz.
@param   {Key}       cozKey     A private coz key.
@param   {Can}       [canon]    Array for canonical keys.
@returns {Coz}                  Coz that may have been modified from given.
@throws  {CozError}             Fails on invalid key, parse error, mismatch fields.
 */
async function Sign(coz, cozKey, canon) {
	if (CZK.IsRevoked(cozKey)) {
		throw new CozError("REVOKED", "Coz: key is revoked");
	}

	coz.pay.alg = cozKey.alg;
	coz.pay.tmb = await CZK.Thumbprint(cozKey);
	coz.pay.now = Math.round((Date.now() / 1000)); // Unix timestamp.

	if (!isEmpty(canon)) {
		coz.pay = await Can.Canonical(coz.pay, canon);
	}

	coz.sig = await SignPayRaw(JSON.stringify(coz.pay), cozKey);
	return coz;
}



/**
SignPayRaw signs message with private Coz key and returns b64ut sig.
The signed message is cad, the digest of pay, so ECDSA signs H(cad) as in Coz 1.0.
@param   {Pay}       pay      Raw pay, a JSON object. e.g. `{"alg"...}`
@param   {Key}       cozKey
@returns {Sig}
@throws  {error}     Error, SyntaxError, DOMException, TypeError
@throws  {CozError}  Fails if the key is revoked, pay is empty, pay is not a
                     strict JSON object, or its standard fields are invalid,
                     like Go.
 */
async function SignPayRaw(pay, cozKey) {
	if (CZK.IsRevoked(cozKey)) { // Like Go, a revoked key must not sign.
		throw new CozError("REVOKED", "Coz: key is revoked");
	}
	if (pay === "") { // Like Go, an empty pay is missing.
		throw new CozError("MISSING_PAY", "Coz: missing pay");
	}
	const p = pay.trim();
	if (p === "null") { // Like Go, a null pay is not a pay.
		throw new CozError("TYPE", "Coz: pay must not be null");
	}
	if (p[0] !== "{") { // Like Go, pay must be an object.
		throw new CozError("NOT_OBJECT", "Coz: pay must be an object");
	}
	// Like Go, pay must be strict JSON with valid standard fields.
	const members = RawMembers(pay);
	// Values of the standard fields, parsed from the members RawMembers scanned.
	const fields = {};
	for (const f of ["alg", "tmb", "typ", "msg", "dig"]) {
		if (members.has(f)) {
			fields[f] = JSON.parse(members.get(f));
		}
	}
	checkPayFields(fields, members, "SignPayRaw");
	// Like Go, a pay alg or tmb that is set must match the key.  Neither is added.
	if (fields.alg !== undefined && fields.alg !== cozKey.alg) {
		throw new CozError("ALG_MISMATCH", `Coz: pay.alg "${fields.alg}" does not match key.alg "${cozKey.alg}"`);
	}
	if (fields.tmb !== undefined && fields.tmb !== cozKey.tmb) {
		throw new CozError("TMB_MISMATCH", `Coz: pay.tmb "${fields.tmb}" does not match key.tmb "${cozKey.tmb ?? ""}"`);
	}
	const impl = SigImpl(cozKey.alg);
	if (impl !== null) {
		const cad = new Uint8Array(await cadBuffer(pay, cozKey.alg));
		return ArrayBufferTo64ut(impl.Sign(B64ToUint8Array(cozKey.prv), cad));
	}
	return CTK.CryptoKey.SignBufferB64(
		await CTK.CryptoKey.FromCozKey(cozKey),
		await cadBuffer(pay, cozKey.alg)
	);
}



/**
SignCozRaw signs in place coz.pay with a private Coz key, but unlike
Sign, does not set `alg`, `tmb` or `now`. The optional canon is used to
canonicalize pay before signing. 
@param   {Coz}       coz        Object coz.
@param   {Key}       cozKey     A private coz key.
@param   {Can}     [canon]    Array for canonical keys.
@returns {Coz}                  Coz with new `sig` and canonicalized `pay`.
@throws  {CozError}             Fails on rvk or mismatch `alg` or `tmb`.
 */
async function SignCozRaw(coz, cozKey, canon) {
	if (CZK.IsRevoked(cozKey)) {
		throw new CozError("REVOKED", "Coz: key is revoked");
	}
	if (!isEmpty(coz.pay.alg) && coz.pay.alg !== cozKey.alg) {
		throw new CozError("ALG_MISMATCH", `SignCozRaw: key.alg "${cozKey.alg}" and pay.alg "${coz.pay.alg}" do not match`);
	}
	if (!isEmpty(coz.pay.tmb) && coz.pay.tmb !== cozKey.tmb) {
		throw new CozError("TMB_MISMATCH", `SignCozRaw: key tmb "${cozKey.tmb ?? ""}" and pay.tmb "${coz.pay.tmb}" do not match`);
	}

	if (!isEmpty(canon)) {
		coz.pay = await Can.Canonical(coz.pay, canon);
	}
	coz.sig = await SignPayRaw(JSON.stringify(coz.pay), cozKey);
	return coz;
}



/**
CheckMembers strictly unmarshals a raw coz string like Go's Coz.UnmarshalJSON.
Besides strict JSON, it rejects standard fields that are incorrectly typed.
Empty is not omitted: "cad":"" errors, while no cad is fine. A key is type
checked, and if alg is present it is also checked with Consistent, like Go. A
key without alg is only type checked.
Does not check the pay's contents. Returns the top level members.
@param   {string}  text  Raw coz JSON.
@returns {Map<string,string>}
@throws  {CozError}      On invalid input.
 */
async function CheckMembers(text) {
	// Like Go, where null unmarshals to nothing, a null coz has no pay.
	if (/^[ \t\n\r]*null[ \t\n\r]*$/.test(text)) {
		throw new CozError("MISSING_PAY", "Coz: missing pay");
	}
	const members = RawMembers(text); // Also rejects a non object coz.
	// Standard fields, if present, must have the type Coz specifies.
	for (const f of ["pay", "key", "can", "cad", "czd", "sig"]) {
		if (members.get(f) === "null") {
			throw new CozError("TYPE", `Coz: ${f} must not be null`);
		}
	}
	for (const f of ["cad", "sig", "czd"]) {
		if (members.has(f)) {
			const v = JSON.parse(members.get(f));
			if (typeof v !== "string") {
				throw new CozError("TYPE", `Coz: ${f} must be a b64ut string`);
			}
			// Throws unless canonical b64ut. Like Go, it must not be empty.
			if (B64ToUint8Array(v).length === 0) {
				throw new CozError("EMPTY", `Coz: ${f} must not be empty`);
			}
		}
	}
	if (members.has("can")) {
		const can = JSON.parse(members.get("can"));
		if (!Array.isArray(can) || !can.every((e) => typeof e === "string")) {
			throw new CozError("TYPE", "Coz: can must be an array of strings");
		}
	}
	if (members.has("key")) {
		const raw = members.get("key");
		if (raw[0] !== "{") {
			throw new CozError("NOT_OBJECT", "Coz: key must be an object");
		}
		const km = RawMembers(raw);
		const key = JSON.parse(raw);
		for (const f of ["alg", "tag", "typ"]) {
			// typeof null is "object", so null errors too.
			if (key[f] !== undefined && typeof key[f] !== "string") {
				throw new CozError("TYPE", `Coz: key.${f} must be a string`);
			}
		}
		if (key.alg === "") {
			throw new CozError("EMPTY", "Coz: key.alg must not be empty");
		}
		for (const f of ["prv", "pub", "tmb"]) {
			// Standard fields, if present, must have the type Coz specifies.
			if (km.get(f) === "null") {
				throw new CozError("TYPE", `Coz: key.${f} must be a b64ut string`);
			}
			if (km.has(f)) {
				if (typeof key[f] !== "string") {
					throw new CozError("TYPE", `Coz: key.${f} must be a b64ut string`);
				}
				if (B64ToUint8Array(key[f]).length === 0) {
					throw new CozError("EMPTY", `Coz: key.${f} must not be empty`);
				}
			}
		}
		for (const f of ["now", "rvk"]) {
			if (km.has(f)) {
				validateRawTimestamp(f, km.get(f));
			}
		}
		// Like Go's Key.UnmarshalJSON, Consistent runs only when alg is present.
		if (key.alg !== undefined) {
			try {
				await CZK.CheckConsistent({ ...key });
			} catch (e) {
				if (e instanceof CozError) {
					throw new CozError(e.code, `Coz: key is not consistent; ${e.message}`);
				}
				throw e;
			}
		}
	}
	return members;
}

/**
CheckPay validates the raw pay of a coz like Go's Pay.unmarshal: pay must be
an object, its standard fields must have the types Coz specifies, alg and tmb
must not be empty, and now and rvk must be non-negative integers up to
2^53 - 1.
@param   {string|undefined}  rawPay  Raw pay text, or undefined if missing.
@param   {string}            name    Caller name for error messages.
@returns {object}                    The parsed pay.
@throws  {CozError}                  On missing or invalid pay.
 */
function CheckPay(rawPay, name) {
	if (rawPay === undefined) {
		throw new CozError("MISSING_PAY", "Coz: missing pay");
	}
	if (rawPay[0] !== "{") {
		throw new CozError("NOT_OBJECT", `${name}: pay must be an object`);
	}
	const pay = JSON.parse(rawPay);
	checkPayFields(pay, RawMembers(rawPay), name);
	return pay;
}


/**
checkPayFields applies CheckPay's standard field rules to a pay object and the
raw top level members of the same pay.
@param   {object}              pay         The parsed pay.
@param   {Map<string,string>}  payMembers  Raw top level members of the pay.
@param   {string}              name        Caller name for error messages.
@throws  {CozError}            On invalid fields.
 */
function checkPayFields(pay, payMembers, name) {
	// Standard fields, if present, must have the type Coz specifies.
	for (const f of ["alg", "tmb", "typ"]) {
		if (pay[f] !== undefined && typeof pay[f] !== "string") {
			throw new CozError("TYPE", `${name}: pay.${f} must be a string`);
		}
	}
	// A present alg or tmb can't be absent, so it must not be empty.
	for (const f of ["alg", "tmb"]) {
		if (pay[f] === "") {
			throw new CozError("EMPTY", `${name}: pay.${f} must not be empty`);
		}
	}
	// Custom fields msg and dig, if present, are a string and a non-empty b64ut.
	if (pay.msg !== undefined && typeof pay.msg !== "string") {
		throw new CozError("TYPE", `${name}: pay.msg must be a string`);
	}
	if (pay.dig !== undefined) {
		if (typeof pay.dig !== "string") {
			throw new CozError("TYPE", `${name}: pay.dig must be a b64ut string`);
		}
		if (B64ToUint8Array(pay.dig).length === 0) {
			throw new CozError("EMPTY", `${name}: pay.dig must not be empty`);
		}
	}
	// Go decodes pay.tmb as B64, which rejects non-canonical base64.
	if (typeof pay.tmb === "string") {
		B64ToUint8Array(pay.tmb);
	}
	// Spec: "rvk and now must be non-negative integers less than or equal to
	// 2^53 – 1".
	// Checked on the raw token since 1.0 and 1e2 are not integers in Go.
	for (const f of ["now", "rvk"]) {
		if (payMembers.has(f)) {
			validateRawTimestamp(f, payMembers.get(f));
		}
	}
}


/**
Verify returns whether or not the raw coz JSON string is valid. Like Go's
VerifyCoz, the signature is checked over the exact bytes of `pay` as written in
coz, with insignificant whitespace removed.  The digest is never taken from a
parsed and re-serialized object, which would hide duplicate names and change
number and key forms.  coz must be strictly valid JSON (see Parse), no
duplicate names at any depth and no invalid UTF-8, and its members must have
the types Coz specifies.  pay must be an object.  If set, pay.alg and pay.tmb
must match with cozKey, and cad and czd must match pay and sig.  Missing sig
returns false.
@param  {string}   coz          Raw coz JSON. e.g. `{"pay":{...},"sig":"..."}`
@param  {Key}      cozKey       Public Coz key for verification.
@return {boolean}
@throws {error}                 On a non string coz, a TypeError.  Otherwise a CozError,
                                for invalid JSON, invalid fields, or a mismatch.
 */
async function Verify(coz, cozKey) {
	if (typeof coz !== "string") {
		throw new TypeError("Verify: coz must be a raw JSON string, not an object");
	}
	const members = await CheckMembers(coz); // Like Go's Coz.UnmarshalJSON.
	const rawPay = members.get("pay");
	const pay = CheckPay(rawPay, "Verify");
	// Enforce revoke message max size to prevent DoS. Go counts the raw pay bytes.
	if (pay.rvk > 0 && RVK_MAX_SIZE > 0) {
		const paySize = new TextEncoder().encode(rawPay).length;
		if (paySize > RVK_MAX_SIZE) {
			throw new CozError("REVOKE_SIZE", `Verify: revoke message size ${paySize} exceeds RVK_MAX_SIZE ${RVK_MAX_SIZE}`);
		}
	}

	if (!isEmpty(pay.alg) && pay.alg !== cozKey.alg) {
		throw new CozError("ALG_MISMATCH", `Verify: key.alg "${cozKey.alg}" and pay.alg "${pay.alg}" do not match`);
	}
	// Recompute tmb from pub so a key can't claim another key's tmb.
	let tmb = await CTK.CryptoKey.Thumbprint(cozKey);
	if (!isEmpty(cozKey.tmb) && cozKey.tmb !== tmb) {
		throw new CozError("TMB_MISMATCH", `Verify: key tmb "${cozKey.tmb}" does not match its pub`);
	}
	if (!isEmpty(pay.tmb) && pay.tmb !== tmb) {
		throw new CozError("TMB_MISMATCH", `Verify: key tmb "${tmb}" and pay.tmb "${pay.tmb}" do not match`);
	}

	let sig = "";
	if (members.has("sig")) {
		sig = JSON.parse(members.get("sig"));
	}
	const cad = await cadBuffer(Compact(rawPay), cozKey.alg);
	if (members.has("cad") && JSON.parse(members.get("cad")) !== await ArrayBufferTo64ut(cad)) {
		throw new CozError("CAD_MISMATCH", `Verify: coz cad "${JSON.parse(members.get("cad"))}" does not match pay`);
	}
	// Hashing czd only when it is given keeps cozies without it free.
	if (members.has("czd")) {
		const czd = await Can.CanonicalHash64({ cad: await ArrayBufferTo64ut(cad), sig }, Enum.HashAlg(cozKey.alg));
		if (JSON.parse(members.get("czd")) !== czd) {
			throw new CozError("CZD_MISMATCH", `Verify: coz czd "${JSON.parse(members.get("czd"))}" does not match cad and sig`);
		}
	}
	return verifyCad(cozKey, cad, sig);
}


/**
validateRawTimestamp validates the raw JSON token of a pay timestamp. Go only
accepts a plain integer token, so 1.0, 1e2, -0, null, and strings are errors.
@param   {string}  name  Field name, "now" or "rvk".
@param   {string}  raw   Raw JSON token.
@throws  {CozError}      If raw is not an integer in the valid range.
 */
function validateRawTimestamp(name, raw) {
	if (!/^(0|[1-9][0-9]*)$/.test(raw)) {
		throw new CozError("TIMESTAMP", `validateTimestamp: ${name} value ${raw} is invalid. Must be an integer between 0 and ${MaxSafeTimestamp} inclusive`);
	}
	validateTimestamp(Number(raw)); // Digits above 2^53 - 1 round to above the max.
}


/**
VerifyPay verifies a `pay` with `sig` and returns whether or not the message is
verified. Verify does no Coz checks.  If checks are needed, use
Verify(); 
The signed message is cad, the digest of pay, as in Coz 1.0.
@param  {Pay}       pay        pay. e.g. `{"alg"...}`  May also be any message.  
@param  {Key}       cozKey     Coz key for validation.
@param  {Sig}       sig        Signature.
@return {boolean}
@throws {error}
 */
async function VerifyPay(pay, cozKey, sig) {
	SigImpl(cozKey.alg); // Unsupported algs error before hashing.
	return verifyCad(cozKey, await cadBuffer(pay, cozKey.alg), sig);
};

/**
verifyCad returns whether or not sig is a valid signature of cad by cozKey.
@param  {Key}          cozKey  Coz key for validation.
@param  {ArrayBuffer}  cad     Digest of pay.
@param  {Sig}          sig     Signature.
@return {boolean}
@throws {error}
 */
async function verifyCad(cozKey, cad, sig) {
	const impl = SigImpl(cozKey.alg);
	if (impl !== null) {
		return impl.Verify(B64ToUint8Array(cozKey.pub), new Uint8Array(cad), B64ToUint8Array(sig));
	}
	return CTK.CryptoKey.VerifyArrayBuffer(
		cozKey.alg,
		await CTK.CryptoKey.FromCozKey(cozKey, true),
		cad,
		await B64uToArrayBuffer(sig),
	);
}

/**
cadBuffer returns cad, the digest of pay with alg's hash, as an ArrayBuffer.
@param  {Pay}          pay   pay. e.g. `{"alg"...}`  May also be any message.
@param  {Alg}          alg
@return {ArrayBuffer}
 */
async function cadBuffer(pay, alg) {
	return Digest(Enum.HashAlg(alg), await SToArrayBuffer(pay));
}



/**
Meta calculates a Meta object with the fields [alg,now,tmb,typ,can,cad,sig,czd]
derived from the raw coz JSON string.  Like Go's MetaWithAlg, cad is the digest
of the compact raw `pay` as written, so it matches what Verify checks.  Meta
always calculates `can` and `cad`, copies pay [alg,now,tmb,typ] if populated,
and calculates `czd` if `sig` is set.  pay must be set, even if empty.
Either pay.alg or parameter alg must be set.

Errors when
1. coz is not a string, or is invalid JSON or has invalid members.
2. Pay doesn't exist.
3. No alg is given (both pay.alg and alg are empty).
4. Pay.alg doesn't match parameter alg if both are set.

Meta does no cryptographic verification.
@param  {string}   coz      Raw coz JSON.
@param  {Alg}      [alg]    pay.alg takes precedence.
@return {Meta}              Meta object [alg,now,tmb,typ,can,cad,sig,czd].
@throws {error}             A TypeError for a non string coz, otherwise a CozError.
 */
async function Meta(coz, alg) {
	if (typeof coz !== "string") {
		throw new TypeError("Meta: coz must be a raw JSON string, not an object");
	}
	const members = await CheckMembers(coz);
	const rawPay = members.get("pay");
	// Use the same missing pay wording as Go.
	if (rawPay === undefined) {
		throw new CozError("MISSING_PAY", "Meta: missing pay");
	}
	const pay = CheckPay(rawPay, "Meta");
	let meta = {};

	// Alg check section. Assumes later digest errors on bad alg.
	if (isEmpty(alg)) {
		if (isEmpty(pay.alg)) {
			throw new CozError("UNKNOWN_ALG", "Meta: pay.alg or alg parameter must be set")
		}
		meta.alg = pay.alg
	} else {
		meta.alg = alg
	}
	if (!isEmpty(pay.alg) && meta.alg !== pay.alg) {
		throw new CozError("ALG_MISMATCH", `Meta: pay.alg "${pay.alg}" and alg parameter "${alg}" do not match`);
	}

	// Copy these if present, even if "" or 0, so they are as written.
	if (pay.now !== undefined) {
		meta.now = pay.now
	}
	if (pay.tmb !== undefined) {
		meta.tmb = pay.tmb
	}
	if (pay.typ !== undefined) {
		meta.typ = pay.typ
	}

	// Raw names keep order of appearance, which integer like names lose in objects.
	meta.can = [...RawMembers(rawPay).keys()];
	meta.cad = await ArrayBufferTo64ut(await cadBuffer(Compact(rawPay), meta.alg));
	const rawSig = members.get("sig");
	if (rawSig !== undefined) {
		meta.sig = JSON.parse(rawSig);
		meta.czd = await Can.CanonicalHash64({
			cad: meta.cad,
			sig: meta.sig
		}, Enum.HashAlg(meta.alg));
	}

	return meta;
}


/**
MetaCozArray returns the Meta fields that are the same in every coz of cozies,
an array of raw coz JSON strings, omitting fields that differ or are missing
from any coz.  Each coz is passed to Meta with alg, so an invalid coz throws
Meta's error.  An empty array returns an empty Meta, since no field is common.
MetaCozArray is a JS-only extra that is not in the Go reference.
@param  {string[]} cozies  Array of raw coz JSON strings.
@param  {Alg}      [alg]   Passed to Meta for each coz.
@return {Meta}             Common Meta fields.
@throws {error}
 */
async function MetaCozArray(cozies, alg) {
	if (!Array.isArray(cozies)) {
		throw new TypeError("MetaCozArray: cozies must be an array of raw JSON strings");
	}
	let meta;
	for (const coz of cozies) {
		const m = await Meta(coz, alg);
		if (meta === undefined) {
			meta = m;
			continue;
		}
		// Keep only fields present and equal in both; can is the only array.
		for (const f of Object.keys(meta)) {
			if (m[f] === undefined || JSON.stringify(m[f]) !== JSON.stringify(meta[f])) {
				delete meta[f];
			}
		}
	}
	return meta ?? {};
}

///////////////////////////////////
// Base Conversion
///////////////////////////////////

/**
Converts a string (UTF-8) to an ArrayBuffer.
@param  {string}        string
@return {ArrayBuffer}
 */
async function SToArrayBuffer(string) {
	return new TextEncoder().encode(string).buffer; // Suppose to be always in UTF-8
}

/**
B64uToArrayBuffer takes a b64 (truncated or not truncated, padded or not
padded) UTF-8 string and decodes it to an ArrayBuffer.
@param   {B64}          string 
@returns {ArrayBuffer}
 */
function B64uToArrayBuffer(string) {
	return B64ToUint8Array(string).buffer;
};

/**
B64ToUint8Array takes a b64 string (truncated or not truncated, padded or not
padded) and decodes it back into a string.
@param   {B64}          string 
@returns {Uint8Array}
@throws  {CozError}     TYPE if string is not canonical b64ut.
 */
function B64ToUint8Array(string) {
	// Make sure that the encoding is canonical.  See issue "Enforce Canonical
	// Base64 encoding" https://github.com/Cyphrme/Coz/issues/18. Alternatively
	// to this method, we could write our own encoder as Mozilla suggests.
	// https://developer.mozilla.org/en-US/docs/Glossary/Base64#solution_1_%E2%80%93_escaping_the_string_before_encoding_it
	string = string.replace(/-/g, '+').replace(/_/g, '/')

	let reencode;
	try {
		reencode = btoa(atob(string)).replace(/=/g, '');
	} catch (e) { // atob rejects characters and lengths that are not base64.
		throw new CozError("TYPE", e.message);
	}
	if (reencode !== string) {
		throw new CozError("TYPE", 'Non-canonical base64 string');
	}

	// atob doesn't care about the padding character '=', but does not like URI
	// encoding.  
	return Uint8Array.from(atob(string), c => c.charCodeAt(0));
};

/**
ArrayBufferTo64ut returns a b64 string from an Array buffer.
@param   {ArrayBuffer} buffer  Arbitrary bytes. UTF-16 is Javascript native.
@returns {B64}
 */
function ArrayBufferTo64ut(buffer) {
	return btoa(String.fromCharCode.apply(null, new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}


///////////////////////////////////
// Helpers - Taken from Cyphr.me
///////////////////////////////////

/**
isEmpty is a helper function to determine if thing is empty. 

Functions are considered always not empty. 

Arrays: Only if an array has no elements it is empty.  isEmpty does not check
element contents.  (For item contents, do: `isEmpty(array[0])`)

Objects are empty if they have no keys. (Returns len === 0 of object keys.)

NaN returns true.  (NaN === NaN is always false, as NaN is never equal to
anything. NaN is the only JavaScript value unequal to itself.)

Don't use on HTMl elements. For HTML elements, use the !== equality check
(element !== null). TODO fix this

Cannot use CryptoKey with this function since (len === 0) always. 
@param   {any}     thing    Thing you wish was empty.  
@returns {boolean}          Boolean.  
*/
function isEmpty(thing) {
	if (typeof thing === 'function') {
		return false
	}

	if (Array.isArray(thing)) {
		if (thing.length == 0) {
			return true
		}
	}

	if (thing === Object(thing)) {
		if (Object.keys(thing).length === 0) {
			return true
		}
		return false
	}

	if (!isBool(thing)) {
		return true
	}
	return false
}


/**
isBool is a helper function to determine boolean.  

Javascript, instead of considering everything false except a few key words,
decided everything is true instead of a few key words.  Why?  Because
Javascript.  This function inverts that assumption, so that everything can be
considered false unless true. 
@param   {any}      bool   Thing that you wish was a boolean.  
@returns {boolean}         An actual boolean.
*/
function isBool(bool) {
	if (
		bool === false ||
		bool === "false" ||
		bool === undefined ||
		bool === "undefined" ||
		bool === "" ||
		bool === 0 ||
		bool === "0" ||
		bool === null ||
		bool === "null" ||
		bool === "NaN" ||
		Number.isNaN(bool) ||
		bool === Object(bool) // isObject
	) {
		return false
	}
	return true
}


// MaxSafeTimestamp is the maximum valid timestamp value: 2^53 - 1.
const MaxSafeTimestamp = 9007199254740991;

// RVK_MAX_SIZE is the maximum allowed payload size in bytes for revoke
// messages.  Prevents DoS via oversized revoke payloads.  Set to 0 to
// disable.  Default is 2048 bytes.  Matches Go's coz.RVK_MAX_SIZE.
let RVK_MAX_SIZE = 2048;


/**
validateTimestamp checks whether a timestamp is within the allowed range
[0, 2^53 - 1].  Throws if invalid.  Matches Go's Timestamp.Valid().
t must be an integer of type number and not -0.
@param   {number}  t  Timestamp value.
@throws  {CozError}   If t is outside the valid range.
 */
function validateTimestamp(t) {
	// JSON can carry null, strings, floats and -0, which Go's integer timestamp rejects.
	if (typeof t !== "number" || !Number.isInteger(t) || Object.is(t, -0) || t < 0 || t > MaxSafeTimestamp) {
		throw new CozError("TIMESTAMP", `validateTimestamp: value ${t} is invalid. Must be between 0 and ${MaxSafeTimestamp} inclusive`);
	}
}

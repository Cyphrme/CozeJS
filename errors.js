"use strict";

export {
	CozError,
	Codes,
	CodeMessages,
}

/**
Codes lists every Coz error code, in the same order as Go's coz.Codes. The
codes are the strings in the shared test/errors.json, so each implementation
reports the same code for the same failure. A signature that fails to verify is
not an error, so no code covers it.
@type {string[]}
 */
const Codes = [
	"JSON", "DUPLICATE", "NOT_OBJECT", "MISSING_PAY", "TYPE", "EMPTY",
	"TIMESTAMP", "UNKNOWN_ALG", "ALG_MISMATCH", "TMB_MISMATCH", "CAD_MISMATCH",
	"CZD_MISMATCH", "KEY_INCONSISTENT", "KEY", "REVOKE_SIZE", "REVOKED",
];

// CodeMessages describes each code, the same as Go's coz.CodeMessages.
const CodeMessages = {
	JSON:             "Invalid JSON or UTF-8, or trailing data.",
	DUPLICATE:        "Duplicate JSON name at any depth.",
	NOT_OBJECT:       "A value that must be a JSON object.",
	MISSING_PAY:      "No pay.",
	TYPE:             "Incorrectly typed field, or invalid b64ut.",
	EMPTY:            "Empty field that must not be empty.",
	TIMESTAMP:        "now or rvk out of range or not an integer.",
	UNKNOWN_ALG:      "Unknown, unsupported, or absent alg.",
	ALG_MISMATCH:     "Key, pay, or parameter algs differ.",
	TMB_MISMATCH:     "tmb is not the thumbprint of pub.",
	CAD_MISMATCH:     "cad is not the digest of pay.",
	CZD_MISMATCH:     "czd is not the digest of cad and sig.",
	KEY_INCONSISTENT: "Key fields disagree, e.g. pub is not prv's.",
	KEY:              "Missing or malformed key material.",
	REVOKE_SIZE:      "Revoke pay larger than RVK_MAX_SIZE.",
	REVOKED:          "Signing with a revoked key.",
};

/**
CozError is the error Coz throws for the failures in Codes. Its code is one of
Codes, e.g. "MISSING_PAY", like Node's err.code. Go's errors.Is(err,
coz.ErrMissingPay) is err.code === "MISSING_PAY" here. Error text is not
specification, so only the code is shared with the other implementations.
CozError is a JS-only extra: Go's Code is itself the error.
 */
class CozError extends Error {
	/**
	constructor creates a CozError with code and message.
	@param {string}  code     One of Codes.
	@param {string}  message  Human readable error text.
	 */
	constructor(code, message) {
		super(message);
		this.name = "CozError";
		this.code = code;
	}
}

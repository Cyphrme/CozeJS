#!/usr/bin/env bash
#
# See https://github.com/zamicol/watch for automation.

# Coz Core
(
cd $COZJS 
esbuild join.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz.min.js
# Copy for verifier app
cp coz.min.js     verifier/coz.min.js
cp coz.min.js.map verifier/coz.min.js.map
)

# Coz all 
(
cd $COZJS/all; 
esbuild join_all.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_all.min.js;
# Copy for testing
cp coz_all.min.js     ../verifier/coz_all.min.js
cp coz_all.min.js.map ../verifier/coz_all.min.js.map
)

# Coz standard
(
cd $COZJS/standard; 
esbuild join_standard.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_standard.min.js
)

# Coz noble (optional): core plus the noble algs, built from Paul Miller's
# noble libraries pinned at 2.5.0.  npm is not needed.  Either
#   - set NOBLE_CURVES and NOBLE_HASHES to git checkouts of the 2.5.0 tags, e.g.
#       git clone --depth 1 --branch 2.5.0 https://github.com/paulmillr/noble-curves
#       git clone --depth 1 --branch 2.5.0 https://github.com/paulmillr/noble-hashes
#     (esbuild bundles the TypeScript in their src/ directories), or
#   - run `npm ci` to install them under node_modules from the lock file.
# Without either, the noble bundle is skipped.
(
cd $COZJS/noble
if [[ -n $NOBLE_CURVES || -n $NOBLE_HASHES ]]; then
	NOBLE_NM=$(mktemp -d)
	mkdir -p "$NOBLE_NM/@noble"
	ln -s "$(realpath "$NOBLE_CURVES/src")" "$NOBLE_NM/@noble/curves"
	ln -s "$(realpath "$NOBLE_HASHES/src")" "$NOBLE_NM/@noble/hashes"
	NODE_PATH=$NOBLE_NM esbuild join_noble.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_noble.min.js
	rm -r "$NOBLE_NM"
elif [[ -d $COZJS/node_modules/@noble/curves && -d $COZJS/node_modules/@noble/hashes ]]; then
	esbuild join_noble.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_noble.min.js
else
	echo "BUILD.sh: skipping noble/coz_noble.min.js; set NOBLE_CURVES and NOBLE_HASHES to git checkouts of noble-curves and noble-hashes 2.5.0, or run 'npm ci'."
fi
)

# Coz noble PQ (optional): the noble bundle plus MLDSA65-Ed25519, built from
# Paul Miller's noble libraries, curves and hashes pinned at 2.5.0 and
# post-quantum at 0.8.0.  npm is not needed.  Either
#   - set NOBLE_CURVES, NOBLE_HASHES and NOBLE_POST_QUANTUM to git checkouts of
#     those tags, e.g.
#       git clone --depth 1 --branch 0.8.0 https://github.com/paulmillr/noble-post-quantum
#     (esbuild bundles the TypeScript in their src/ directories), or
#   - run `npm ci` to install them under node_modules from the lock file.
# Without either, the noble PQ bundle is skipped.
(
cd $COZJS/noble_pq
if [[ -n $NOBLE_POST_QUANTUM ]]; then
	NOBLE_NM=$(mktemp -d)
	mkdir -p "$NOBLE_NM/@noble"
	ln -s "$(realpath "$NOBLE_CURVES/src")" "$NOBLE_NM/@noble/curves"
	ln -s "$(realpath "$NOBLE_HASHES/src")" "$NOBLE_NM/@noble/hashes"
	ln -s "$(realpath "$NOBLE_POST_QUANTUM/src")" "$NOBLE_NM/@noble/post-quantum"
	NODE_PATH=$NOBLE_NM esbuild join_noble_pq.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_noble_pq.min.js
	rm -r "$NOBLE_NM"
elif [[ -d $COZJS/node_modules/@noble/curves && -d $COZJS/node_modules/@noble/hashes && -d $COZJS/node_modules/@noble/post-quantum ]]; then
	esbuild join_noble_pq.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_noble_pq.min.js
else
	echo "BUILD.sh: skipping noble_pq/coz_noble_pq.min.js; set NOBLE_CURVES, NOBLE_HASHES and NOBLE_POST_QUANTUM to git checkouts of noble-curves and noble-hashes 2.5.0 and noble-post-quantum 0.8.0, or run 'npm ci'."
fi
)

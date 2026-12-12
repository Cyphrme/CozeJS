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

# Coz noble (optional): core plus the noble algs.  Requires `npm install` for
# the pinned @noble devDependencies.
(
cd $COZJS/noble;
esbuild join_noble.js --bundle --format=esm --platform=browser --minify --sourcemap --outfile=coz_noble.min.js
)

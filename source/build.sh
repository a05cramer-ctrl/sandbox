#!/bin/sh
set -e
cd "$(dirname "$0")"
rm -rf dist && mkdir -p dist/api
npx esbuild src/main.js --bundle --format=esm --minify --outfile=dist/app.js --loader:.py=text --loader:.cjs=text --external:*.woff2 --log-level=warning
cp index.html config.js vercel.json dist/
cp ../art/favicon.svg dist/
cp api/*.js dist/api/
cp node_modules/unkernel/dist/unkernel.wasm dist/
cp node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2 node_modules/@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2 node_modules/@fontsource/jetbrains-mono/files/jetbrains-mono-latin-500-normal.woff2 dist/
cp ../t1/debian.erofs dist/
[ -f ../art/og.jpg ] && cp ../art/og.jpg dist/ || true
printf 'node_modules\n.env*\n.vercel\n' > dist/.gitignore
ls -la dist | head -30

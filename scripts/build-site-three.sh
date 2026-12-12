#!/usr/bin/env bash
# Optional maintainer task. Production serves the committed module without npm or a CDN.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
npm pack --ignore-scripts --silent three@0.175.0
echo "44d1b679ef9034057d9a1e43b6aa7e1af76397b5d31a128233c6f94b5619c67a  three-0.175.0.tgz" | shasum -a 256 -c -
tar -xzf three-0.175.0.tgz package/build/three.module.js package/build/three.core.js package/LICENSE
cat >entry.js <<'JS'
export { AdditiveBlending,BufferGeometry,Float32BufferAttribute,Group,LineSegments,Mesh,PerspectiveCamera,PlaneGeometry,Points,Scene,ShaderMaterial,Vector2,Vector3,WebGLRenderer } from "./package/build/three.module.js";
JS
npx --yes esbuild@0.25.12 entry.js --bundle --minify --format=esm --legal-comments=none --outfile=bundle.js
{
  echo '/*! Three.js 0.175.0 — MIT. See scripts/build-site-three.sh for the pinned build.'
  cat package/LICENSE
  echo '*/'
  sed 's/[[:blank:]]*$//' bundle.js
} > "$root/site/three-r175.js"

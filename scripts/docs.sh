#!/bin/sh
# docs.sh builds the documentation site from the pages in docs/ (one
# Markdown file each, written to read on GitHub as well): scripts/docs.awk
# makes the few things MkDocs reads otherwise, mkdocs.yml puts them in
# order, and MkDocs with the Material theme renders them. Nothing on
# the finished site loads from elsewhere: the fonts, the search and the
# diagram renderer are part of it.
#
#   scripts/docs.sh          write the pages to build/docs
#   scripts/docs.sh serve    and preview them at http://127.0.0.1:8000 (Docker)
#   scripts/docs.sh build    and build the site into build/site (Docker)
#
# The docs image (docker build --target docs) does the same and serves the
# site with nginx; setup.sh offers to host it next to tempeh.
set -eu
cd "$(dirname "$0")/.."
out=build/docs
repo=https://github.com/0x3e4/tempeh/blob/main
mkdocs=squidfunk/mkdocs-material:9.8.2

# The diagram renderer, served with the site instead of from a CDN. 11.x is
# the version Material styles; the checksum pins it (the docs image fetches
# it with the same one).
mermaid_version=11.17.2
mermaid_sha256=581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8
mermaid=build/cache/mermaid-$mermaid_version.min.js
if [ ! -f "$mermaid" ]; then
  mkdir -p build/cache
  url=https://cdn.jsdelivr.net/npm/mermaid@$mermaid_version/dist/mermaid.min.js
  if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$mermaid.part" "$url"; else wget -q -O "$mermaid.part" "$url"; fi
  mv "$mermaid.part" "$mermaid"
fi
if [ "$(sha256sum "$mermaid" | cut -d' ' -f1)" != "$mermaid_sha256" ]; then
  rm -f "$mermaid"
  echo "docs: $mermaid does not have the pinned checksum; removed it" >&2
  exit 1
fi

rm -rf "$out"
mkdir -p "$out/assets/fonts"
cp docs/*.png docs/*.svg "$out/"
cp docs/assets/* "$out/assets/"
cp "$mermaid" "$out/assets/mermaid.min.js"
cp internal/api/dashboard/fonts/*.woff2 internal/api/dashboard/fonts/OFL.txt "$out/assets/fonts/"
awk -v out="$out" -v repo="$repo" -f scripts/docs.awk docs/*.md

# Every page must be in mkdocs.yml's nav (MkDocs, strict, fails on one
# there that does not exist). A checkout on Windows may end its lines in
# CRLF, which the grep in the image does not take for a line's end.
nav=$(tr -d '\r' <mkdocs.yml)
for f in docs/*.md; do
  p=$(basename "$f")
  printf '%s\n' "$nav" | grep -q " $p$" || { echo "docs: $p is not in mkdocs.yml's nav" >&2; exit 1; }
done

case ${1:-} in
  '') echo "wrote $out" ;;
  serve) docker run --rm -it -e NO_MKDOCS_2_WARNING=1 -p 127.0.0.1:8000:8000 -v "$PWD:/docs" "$mkdocs" serve -a 0.0.0.0:8000 ;;
  build) docker run --rm -e NO_MKDOCS_2_WARNING=1 -v "$PWD:/docs" "$mkdocs" build --strict --site-dir build/site ;;
  *) echo "usage: scripts/docs.sh [serve|build]" >&2; exit 2 ;;
esac

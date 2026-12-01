#!/usr/bin/env bash
# Asserts what a built docs image answers over HTTP: 200 for a page, 404 with the
# site's 404 page, its search and its sidebar, for any path that is not a built file, a 301 to the relative
# path with the slash for a page asked without it, UTF-8 text, the security
# headers on every answer, and the cache rule on every answer (a year, immutable,
# in one Cache-Control line for existing content-hashed files on 200, 206 and 304;
# no-cache for everything else). These answers are nginx's, so only a running
# image shows them.
#
#   site/checks/docs-image.sh <image>
#
# Needs docker and curl. Exits 1 naming every answer that is wrong.

set -euo pipefail

image=${1:?usage: docs-image.sh <image>}

tmp=$(mktemp -d)
container=$(docker run -d --rm -p 127.0.0.1::80 "$image")
cleanup() {
	docker rm -f "$container" >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap cleanup EXIT

port=$(docker port "$container" 80/tcp | head -n 1 | sed 's/.*://')
base="http://127.0.0.1:$port"
for _ in $(seq 50); do
	curl -s -o /dev/null "$base/" && break
	sleep 0.2
done

failures=0
fail() {
	echo "FAIL: $*"
	failures=$((failures + 1))
}

# Requests a path (with any extra curl options), leaving its status, Location,
# Content-Type, Content-Encoding, Content-Range, Cache-Control, Vary and ETag in
# the variables of those names and its body in $tmp/body, and asserts the
# security headers and cache rule, which every answer carries.
request() {
	local path=$1
	shift
	local label="GET $path"
	if [ "$#" -gt 0 ]; then
		label="GET $path ($*)"
	fi
	: >"$tmp/body"
	: >"$tmp/headers"
	status=$(curl -s -o "$tmp/body" -D "$tmp/headers" -w '%{http_code}' "$@" "$base$path")
	location=$(header Location)
	content_type=$(header Content-Type)
	content_encoding=$(header Content-Encoding)
	content_range=$(header Content-Range)
	cache_control=$(header Cache-Control)
	vary=$(header Vary)
	etag=$(header ETag)
	expect "$label X-Frame-Options count" "$(header_count X-Frame-Options)" 1
	expect "$label X-Frame-Options" "$(header X-Frame-Options)" SAMEORIGIN
	expect "$label X-Content-Type-Options count" "$(header_count X-Content-Type-Options)" 1
	expect "$label X-Content-Type-Options" "$(header X-Content-Type-Options)" nosniff
	local want_cc="no-cache"
	case "$status" in
	200 | 206 | 304)
		if is_hashed_path "$path"; then
			want_cc="public, max-age=31536000, immutable"
		fi
		;;
	esac
	expect "$label Cache-Control count" "$(header_count Cache-Control)" 1
	expect "$label Cache-Control" "$cache_control" "$want_cc"
	if [ "$want_cc" = "no-cache" ]; then
		expect "$label Expires count" "$(header_count Expires)" 0
	fi
}
is_hashed_path() {
	local path=${1%%\?*}
	case "$path" in
	*/) return 1 ;;
	/_astro/*) return 0 ;;
	esac
	[[ "$path" =~ ^/pagefind/(fragment/[a-z][a-z0-9-]*_[0-9a-f]{7,}\.pf_fragment|index/[a-z][a-z0-9-]*_[0-9a-f]{7,}\.pf_index|pagefind\.[a-z][a-z0-9-]*_[0-9a-f]{7,}\.pf_meta)$ ]]
}
header() {
	grep -i "^$1:" "$tmp/headers" | head -n 1 | cut -d: -f2- | sed 's/^ *//; s/\r$//' || true
}
header_count() {
	grep -ci "^$1:" "$tmp/headers" || true
}
body_bytes() {
	wc -c <"$tmp/body" | tr -d ' '
}
find_first() {
	docker exec "$container" sh -c "cd /usr/share/nginx/html && $1" | sort | awk 'NR == 1 { sub(/^\./, ""); print }'
}
expect() {
	local what=$1 actual=$2 expected=$3
	[ "$actual" = "$expected" ] || fail "$what: got '$actual', want '$expected'"
}
expect_body() {
	local what=$1 text=$2
	grep -qF -- "$text" "$tmp/body" || fail "$what: the body does not contain '$text'"
}

# Any page the image holds below the home page, so the check follows the site's
# pages wherever they move.
page=$(find_first 'find . -mindepth 2 -name index.html' | sed 's|index\.html$||')
[ -n "$page" ] || fail "the image holds no page below the home page"

request /
expect "GET / status" "$status" 200
expect "GET / Content-Type" "$content_type" "text/html; charset=utf-8"

request "$page"
expect "GET $page status" "$status" 200
expect "GET $page Content-Type" "$content_type" "text/html; charset=utf-8"
page_etag=$etag
[ -n "$page_etag" ] || fail "GET $page: missing ETag"

# Relative, so a proxy terminating TLS in front of nginx keeps the reader on https.
request "${page%/}"
expect "GET ${page%/} status" "$status" 301
expect "GET ${page%/} Location" "$location" "$page"

request "${page%/}" -H "If-None-Match: $page_etag"
expect "GET ${page%/} (If-None-Match) status" "$status" 301
expect "GET ${page%/} (If-None-Match) Location" "$location" "$page"

request "${page%/}?q=1"
expect "GET ${page%/}?q=1 status" "$status" 301
expect "GET ${page%/}?q=1 Location" "$location" "$page?q=1"

# /_astro/ is a directory every Astro build writes and no page: neither it nor its
# path without the slash is a page. Missing paths under /_astro/ and /pagefind/
# answer 404 with no-cache, never the year-long rule. The /production-deployment/
# links are pages released binaries print, which moved when the docs were
# reorganized and are not redirected.
not_found_etag=
for path in /no/such/page/ /no/such/page /getting-started/no-such-page/ /404 /404/ /404.html /index \
	/_astro/ /_astro /_astro/no-such-file.js \
	/pagefind/fragment/no-such.pf_fragment /pagefind/no-such.pf_meta \
	/production-deployment/monitoring/ /production-deployment/cloudflare-nginx/ \
	/production-deployment/reverse-proxy/; do
	request "$path"
	expect "GET $path status" "$status" 404
	expect "GET $path Content-Type" "$content_type" "text/html; charset=utf-8"
	expect_body "GET $path" "may have moved when the docs were reorganized"
	expect_body "GET $path" "<site-search"
	expect_body "GET $path" 'id="starlight__sidebar"'
	expect_body "GET $path" 'href="/get-started/introduction/"'
	expect_body "GET $path" 'href="/"'
	if [ "$path" = "/no/such/page/" ]; then
		not_found_etag=$etag
	fi
done

for path in /no/such/page/ /_astro/no-such-file.js; do
	request "$path" -H "If-None-Match: ${not_found_etag:-*}"
	expect "GET $path (If-None-Match) status" "$status" 404
done

# Content-hashed files under /_astro/ (stylesheet, script and .webp image) and
# Pagefind's hash-named index pieces (fragment, index chunk and metadata file):
# each carries the year-long immutable header on 200, 304 and 206, along with
# the security headers.
astro_css=$(find_first 'find ./_astro -name "*.css"')
astro_js=$(find_first 'find ./_astro -name "*.js" -size +1023c')
astro_webp=$(find_first 'find ./_astro -name "*.webp"')
pf_fragment=$(find_first 'find ./pagefind/fragment -name "*.pf_fragment"')
pf_index=$(find_first 'find ./pagefind/index -name "*.pf_index"')
pf_meta=$(find_first 'find ./pagefind -maxdepth 1 -name "*.pf_meta"')

[ -n "$astro_css" ] || fail "the image holds no stylesheet under /_astro/"
[ -n "$astro_js" ] || fail "the image holds no script under /_astro/"
[ -n "$astro_webp" ] || fail "the image holds no .webp image under /_astro/"
[ -n "$pf_fragment" ] || fail "the image holds no Pagefind fragment under /pagefind/fragment/"
[ -n "$pf_index" ] || fail "the image holds no Pagefind index chunk under /pagefind/index/"
[ -n "$pf_meta" ] || fail "the image holds no Pagefind metadata file under /pagefind/"

for path in "$astro_css" "$astro_js" "$astro_webp" "$pf_fragment" "$pf_index" "$pf_meta"; do
	[ -n "$path" ] || continue
	request "$path"
	expect "GET $path status" "$status" 200
	expect "GET $path Cache-Control (explicit hashed)" "$cache_control" "public, max-age=31536000, immutable"
done

# Unrecognized fixed-name files sharing a Pagefind suffix must fall back to
# no-cache rather than receiving the year-long immutable header.
docker exec "$container" sh -c '
	printf "fixed\n" > /usr/share/nginx/html/pagefind/fixed-name.pf_meta
	printf "fixed\n" > /usr/share/nginx/html/pagefind/pagefind.en_fixed.pf_meta
	printf "fixed\n" > /usr/share/nginx/html/pagefind/fragment/fixed-name.pf_fragment
	printf "fixed\n" > /usr/share/nginx/html/pagefind/index/fixed-name.pf_index
	chmod a+r \
		/usr/share/nginx/html/pagefind/fixed-name.pf_meta \
		/usr/share/nginx/html/pagefind/pagefind.en_fixed.pf_meta \
		/usr/share/nginx/html/pagefind/fragment/fixed-name.pf_fragment \
		/usr/share/nginx/html/pagefind/index/fixed-name.pf_index
'
for path in /pagefind/fixed-name.pf_meta /pagefind/pagefind.en_fixed.pf_meta \
	/pagefind/fragment/fixed-name.pf_fragment /pagefind/index/fixed-name.pf_index; do
	request "$path"
	expect "GET $path status" "$status" 200
	expect "GET $path Cache-Control (explicit fixed-name)" "$cache_control" "no-cache"
done

# The About page's photo is built as a content-hashed .webp under /_astro/,
# keeping its alternative text and served with the year-long immutable header.
# Every image in the built site goes through Astro into /_astro/; only the
# favicon stays at a fixed address.
request /about/
expect "GET /about/ status" "$status" 200
expect "GET /about/ Content-Type" "$content_type" "text/html; charset=utf-8"
about_img=$(grep -o '<img [^>]*alt="A block of goiabada, the Brazilian guava sweet"[^>]*>' "$tmp/body" | head -n 1 || true)
[ -n "$about_img" ] || fail "GET /about/: missing photo with expected alt text"
about_img_src=$(printf '%s\n' "$about_img" | sed -n 's/.*src="\([^"]*\)".*/\1/p')
case "$about_img_src" in
/_astro/*.webp)
	request "$about_img_src"
	expect "GET $about_img_src status" "$status" 200
	expect "GET $about_img_src Content-Type" "$content_type" "image/webp"
	;;
*)
	fail "GET /about/ photo src: got '$about_img_src', want '/_astro/*.webp'"
	;;
esac

unhashed_images=$(docker exec "$container" sh -c 'cd /usr/share/nginx/html && find . -path ./_astro -prune -o -type f \( -name "*.png" -o -name "*.jpg" -o -name "*.jpeg" -o -name "*.gif" -o -name "*.webp" -o -name "*.svg" -o -name "*.avif" \) -print' | sort)
expect "unhashed images outside /_astro/" "$unhashed_images" ""

if [ -n "$astro_js" ]; then
	request "$astro_js"
	expect "GET $astro_js status" "$status" 200
	astro_js_etag=$etag
	astro_js_vary=$vary
	[ -n "$astro_js_etag" ] || fail "GET $astro_js: missing ETag"

	request "$astro_js" -H "If-None-Match: $astro_js_etag"
	expect "GET $astro_js (If-None-Match) status" "$status" 304
	expect "GET $astro_js (If-None-Match) body length" "$(body_bytes)" 0
	expect "GET $astro_js (If-None-Match) ETag" "$etag" "$astro_js_etag"
	expect "GET $astro_js (If-None-Match) Vary" "$vary" "$astro_js_vary"

	request "$astro_js" -H "Accept-Encoding: gzip"
	expect "GET $astro_js (gzip) status" "$status" 200
	expect "GET $astro_js (gzip) Content-Encoding" "$content_encoding" "gzip"
	expect "GET $astro_js (gzip) Vary" "$vary" "Accept-Encoding"
	astro_js_gz_etag=$etag
	[ -n "$astro_js_gz_etag" ] || fail "GET $astro_js (gzip): missing ETag"
	[ "$astro_js_gz_etag" != "$astro_js_etag" ] || fail "GET $astro_js (gzip): ETag '$astro_js_gz_etag' matches identity ETag"

	request "$astro_js" -H "Accept-Encoding: gzip" -H "If-None-Match: $astro_js_gz_etag"
	expect "GET $astro_js (gzip If-None-Match) status" "$status" 304
	expect "GET $astro_js (gzip If-None-Match) body length" "$(body_bytes)" 0
	expect "GET $astro_js (gzip If-None-Match) ETag" "$etag" "$astro_js_gz_etag"
	expect "GET $astro_js (gzip If-None-Match) Vary" "$vary" "Accept-Encoding"

	request "$astro_js" -H "Range: bytes=0-15"
	expect "GET $astro_js (Range) status" "$status" 206
	expect "GET $astro_js (Range) body length" "$(body_bytes)" 16

	# Unsatisfiable ranges (416) and failed preconditions (412) must carry one
	# no-cache header, never the year-long rule, and preserve 416 Content-Range.
	request "$astro_js" -H "Range: bytes=99999999-"
	expect "GET $astro_js (unsatisfiable Range) status" "$status" 416
	expect "GET $astro_js (unsatisfiable Range) Content-Range count" "$(header_count Content-Range)" 1
	[[ "$content_range" =~ ^bytes\ \*/[0-9]+$ ]] || fail "GET $astro_js (unsatisfiable Range) Content-Range: got '$content_range', want 'bytes */<size>'"
	expect "GET $astro_js (unsatisfiable Range) Content-Encoding count" "$(header_count Content-Encoding)" 0

	request "$astro_js" -H "Accept-Encoding: gzip" -H "Range: bytes=99999999-"
	expect "GET $astro_js (gzip unsatisfiable Range) status" "$status" 416
	expect "GET $astro_js (gzip unsatisfiable Range) Content-Range count" "$(header_count Content-Range)" 1
	[[ "$content_range" =~ ^bytes\ \*/[0-9]+$ ]] || fail "GET $astro_js (gzip unsatisfiable Range) Content-Range: got '$content_range', want 'bytes */<size>'"
	expect "GET $astro_js (gzip unsatisfiable Range) Content-Encoding count" "$(header_count Content-Encoding)" 0

	request "$astro_js" -H 'If-Match: "no-such-etag"'
	expect "GET $astro_js (If-Match) status" "$status" 412
	expect "GET $astro_js (If-Match) Content-Encoding count" "$(header_count Content-Encoding)" 0

	request "$astro_js" -H "Accept-Encoding: gzip" -H 'If-Match: "no-such-etag"'
	expect "GET $astro_js (gzip If-Match) status" "$status" 412
	expect "GET $astro_js (gzip If-Match) Content-Encoding count" "$(header_count Content-Encoding)" 0
fi

if [ -n "$pf_meta" ]; then
	request "$pf_meta"
	expect "GET $pf_meta status" "$status" 200
	pf_meta_etag=$etag
	[ -n "$pf_meta_etag" ] || fail "GET $pf_meta: missing ETag"

	request "$pf_meta" -H "If-None-Match: $pf_meta_etag"
	expect "GET $pf_meta (If-None-Match) status" "$status" 304
	expect "GET $pf_meta (If-None-Match) body length" "$(body_bytes)" 0

	request "$pf_meta" -H "Range: bytes=99999999-"
	expect "GET $pf_meta (unsatisfiable Range) status" "$status" 416
	expect "GET $pf_meta (unsatisfiable Range) Content-Range count" "$(header_count Content-Range)" 1
	[[ "$content_range" =~ ^bytes\ \*/[0-9]+$ ]] || fail "GET $pf_meta (unsatisfiable Range) Content-Range: got '$content_range', want 'bytes */<size>'"

	request "$pf_meta" -H 'If-Match: "no-such-etag"'
	expect "GET $pf_meta (If-Match) status" "$status" 412
fi

# Fixed-address assets revalidate on every use (no-cache), including the search
# loader and worker, UI script and stylesheet, entry and WebAssembly files, and
# the favicon. Both identity and gzip variants preserve their Vary and exact
# ETag (including weakness indicator) across 304 revalidation.
pf_wasm=$(find_first 'find ./pagefind -maxdepth 1 -name "wasm.*.pagefind"')
[ -n "$pf_wasm" ] || fail "the image holds no Pagefind WebAssembly file under /pagefind/"

request /pagefind/pagefind.js
expect "GET /pagefind/pagefind.js status" "$status" 200
expect "GET /pagefind/pagefind.js Content-Encoding count" "$(header_count Content-Encoding)" 0
loader_etag=$etag
loader_vary=$vary
[ -n "$loader_etag" ] || fail "GET /pagefind/pagefind.js: missing ETag"

request /pagefind/pagefind.js -H "If-None-Match: $loader_etag"
expect "GET /pagefind/pagefind.js (If-None-Match) status" "$status" 304
expect "GET /pagefind/pagefind.js (If-None-Match) body length" "$(body_bytes)" 0
expect "GET /pagefind/pagefind.js (If-None-Match) ETag" "$etag" "$loader_etag"
expect "GET /pagefind/pagefind.js (If-None-Match) Vary" "$vary" "$loader_vary"

request /pagefind/pagefind.js -H "Accept-Encoding: gzip"
expect "GET /pagefind/pagefind.js (gzip) status" "$status" 200
expect "GET /pagefind/pagefind.js (gzip) Content-Encoding" "$content_encoding" "gzip"
expect "GET /pagefind/pagefind.js (gzip) Vary" "$vary" "Accept-Encoding"
loader_gz_etag=$etag
loader_gz_vary=$vary
[ -n "$loader_gz_etag" ] || fail "GET /pagefind/pagefind.js (gzip): missing ETag"
[ "$loader_gz_etag" != "$loader_etag" ] || fail "GET /pagefind/pagefind.js (gzip): ETag '$loader_gz_etag' matches identity ETag"
gzip -t "$tmp/body" || fail "GET /pagefind/pagefind.js (gzip): body is not valid gzip"

request /pagefind/pagefind.js -H "Accept-Encoding: gzip" -H "If-None-Match: $loader_gz_etag"
expect "GET /pagefind/pagefind.js (gzip If-None-Match) status" "$status" 304
expect "GET /pagefind/pagefind.js (gzip If-None-Match) body length" "$(body_bytes)" 0
expect "GET /pagefind/pagefind.js (gzip If-None-Match) ETag" "$etag" "$loader_gz_etag"
expect "GET /pagefind/pagefind.js (gzip If-None-Match) Vary" "$vary" "$loader_gz_vary"

request /pagefind/pagefind.js -H "Accept-Encoding: gzip" -H "If-None-Match: $loader_etag"
expect "GET /pagefind/pagefind.js (gzip with identity ETag) status" "$status" 200
expect "GET /pagefind/pagefind.js (gzip with identity ETag) Content-Encoding" "$content_encoding" "gzip"
expect "GET /pagefind/pagefind.js (gzip with identity ETag) ETag" "$etag" "$loader_gz_etag"

request /pagefind/pagefind.js -H "Range: bytes=99999999-"
expect "GET /pagefind/pagefind.js (unsatisfiable Range) status" "$status" 416
expect "GET /pagefind/pagefind.js (unsatisfiable Range) Content-Range count" "$(header_count Content-Range)" 1
[[ "$content_range" =~ ^bytes\ \*/[0-9]+$ ]] || fail "GET /pagefind/pagefind.js (unsatisfiable Range) Content-Range: got '$content_range', want 'bytes */<size>'"

request /pagefind/pagefind.js -H 'If-Match: "no-such-etag"'
expect "GET /pagefind/pagefind.js (If-Match) status" "$status" 412

# Pre-compressed sidecar files must not be served directly.
request /pagefind/pagefind.js.gz
expect "GET /pagefind/pagefind.js.gz status" "$status" 404

for path in /pagefind/pagefind-worker.js /pagefind/pagefind-ui.js /pagefind/pagefind-ui.css \
	/pagefind/pagefind-entry.json "$pf_wasm" /favicon.ico; do
	[ -n "$path" ] || continue
	request "$path"
	expect "GET $path status" "$status" 200
done

# A text file the image is given here, with non-ASCII text, and every text file
# it was built with.
docker exec "$container" sh -c 'printf "Goiabada \342\200\224 autentica\303\247\303\243o\n" > /usr/share/nginx/html/charset-probe.txt'
for path in /charset-probe.txt $(docker exec "$container" sh -c 'cd /usr/share/nginx/html && find . -name "*.txt" ! -name charset-probe.txt' | sed 's|^\.||'); do
	request "$path"
	expect "GET $path status" "$status" 200
	expect "GET $path Content-Type" "$content_type" "text/plain; charset=utf-8"
done

if [ "$failures" -gt 0 ]; then
	echo "$failures answer(s) of $image are wrong"
	exit 1
fi
echo "every answer of $image is right"

# Development

```sh
go test -race ./...                           # unit and integration tests
TEMPEH_TEST_REDIS=redis://localhost:6379 go test ./internal/cluster/ ./cmd/tempeh/   # against Redis or Valkey
go run ./cmd/tempeh run -config deploy/tempeh.local.yaml
make sigma-sync && make bench                 # evaluation cost with all rules
scripts/fuzz.sh                               # every fuzz target, 30s each (FUZZTIME=10m for longer)
```

`make vet` runs `gofmt` and `go vet`, and `make check` validates the
repository's policies and rules with `deploy/tempeh.local.yaml`. Two tests
run only when asked:

- `TEMPEH_NETNS_TEST=1` proves the kernel blocks really drop packets, from a
  client in a network namespace (needs root, iproute2 and curl);
- `TEMPEH_SIGMA_CORPUS=<dir>` compiles a checkout of the SigmaHQ repository
  and reports how much of it loads.

**Performance.** With the default policies plus all 88 SigmaHQ webserver
rules, evaluation takes about 0.2 ms per request on one core
(`make bench`). The Aho–Corasick prefilter of the Sigma rules took about
30% off it; most of what is left is the CEL policies.

## Publishing the rules

`rules/release.json` is what [subscribers](subscribing-to-rules.md#subscribing-to-rules)
get, from the main branch. After a change in `policies/`, whoever holds the
signing key runs `scripts/sign-rules.sh KEYFILE` and commits the file; until
then the change comes with the next image only.

`rules/community.json` holds the [community's](subscribing-to-rules.md#rules-from-the-community)
packs, signed by the same script. A signature vouches for every rule in it,
so for a pull request:

1. Fetch it, and read what you fetched, not the page at GitHub: it may
   have changed since.

   ```sh
   git fetch https://github.com/0x3e4/tempeh pull/N/head
   git diff --stat main...FETCH_HEAD     # nothing but rules/community/*.yaml
   git diff main...FETCH_HEAD
   ```

   Stop at any other file. The next steps run what is in the tree, with
   the signing key at hand.
2. Read each changed line, comments too. Ask what an ordinary request
   would have to look like to match, and try one: `tempeh simulate`, or the
   rule tester on the dashboard.
3. `git cherry-pick main..FETCH_HEAD`: the commits keep their author.
4. Sign, commit `rules/community.json`, and push. The script checks the
   packs first, as the pull request did.

The check on GitHub (`.github/workflows/community-rules.yml`) uses the
checker of the main branch, has no secret and signs nothing.

## Publishing the images

`.github/workflows/build-images.yml` runs on GitHub for each push to `main`
and each release tag. It runs `make vet`, `make check` and the tests with the
race detector, and starts the image once. Only if all of that passes does it
build the [three images](releases-and-security.md#images) and push them to
ghcr.io, as packages of whoever owns the repository.

To build for another architecture yourself:

```sh
docker build --platform linux/arm64 -t tempeh:arm64 .
```

## Making a release

1. Set `version` in `cmd/tempeh/main.go`, and the version in `README.md` and
   `docs/releases-and-security.md`. `go run scripts/cdnranges.go` brings the
   CDNs' address ranges up to date.
2. In `CHANGELOG.md` put `## [1.2.3] - <date>` under *Unreleased*, and the
   comparison links at the end.
3. If `policies/` changed, [sign the rules](#publishing-the-rules).
4. Commit, and push the tag with it:

   ```sh
   git tag -a v1.2.3 -m "tempeh 1.2.3"
   git push origin main v1.2.3
   ```

GitHub then tests and builds as above. Once the images are up, it publishes
the release with its part of the changelog (`scripts/release-notes.sh v1.2.3`
prints it). A tag whose version is not in `main.go` or not in the changelog
stops before that. `v1.2.3-beta.1` becomes a pre-release and leaves `latest`
as it is.

## Dashboard texts

The dashboard's texts are written in English, and each one is its own key
in each language's file in `internal/api/dashboard/`: `de.js`, `es.js`,
`fr.js` and `zh.js` (simplified Chinese). A new or changed text goes into
all of them in the same change. In the page's
HTML a text is translated as it stands; mark code and names with
`translate="no"`. In the scripts it goes through `tr("No logins in
{window}.", {window})`, and on the sign-in pages served from Go through
`en("...")` and `.L.Tr` in the templates. `go test ./internal/api/ -run
TestTranslations` lists every text a language lacks, and every one with
other `{names}` than its English. A new language is a file of the same
keys and a line in the `langs` map of `internal/api/lang.go`, its button in
the account menu and its name in `LANGS` of `i18n.js`.

## Anomaly scenarios

`go test ./internal/learn/ -run Scenario` plays staged attacks (credential
stuffing, a scan, a spread scraper) and harmless surges against a
simulated week of a shop, through the real normal, anomalies and rule
suggestions ([How it is tested](anomalies.md#how-it-is-tested)). A change
to what is learned or suggested should keep them green, and a new kind of
attack worth catching is best added there first.

## Fuzzing

Everything tempeh reads from a client byte by byte has a fuzz target
(`func Fuzz…` in a `fuzz_test.go`):

- the ClientHello and its reassembly from TCP reads;
- the first frames of an HTTP/2 connection, and the saved SYN;
- the PROXY protocol header;
- request bodies of every type (plain and gzip-compressed);
- MCP messages, and the structured fields of HTTP message signatures;
- request paths and hosts, the target of a challenge's redirect, and
  robots.txt.

Besides not crashing, each one checks a property:

- a body gives the same verdict however its writes are cut and whether or
  not it is compressed;
- an MCP message names the same method and tool to tempeh as to a server
  that reads keys exactly;
- a robots.txt pattern matches what the same pattern as a regular
  expression matches;
- a redirect never leaves the site.

The fuzzer saves an input that fails under `testdata/fuzz/<target>/` in the
package. Commit it, and `go test` runs it from then on.
`scripts/fuzz.sh body` runs only the targets of packages whose path
contains `body`.

## Coming from Python or JavaScript

- **Building:** `go build` produces one static binary, with no runtime or
  virtualenv to ship.
- **Dependencies:** they are pinned in `go.mod` and `go.sum` (like a lockfile).
- **Code layout:** each directory is a package. `internal/` packages can only
  be imported from inside this module.
- **Concurrency:** every request runs on its own goroutine (a cheap thread).
  Shared state uses mutexes or atomics. `go test -race` detects data races.
- **Errors:** errors are returned values (`if err != nil`), not exceptions.
- **Where to start reading:** the request path is
  `internal/edge/server.go` (`ServeHTTP`) → `internal/engine/engine.go`
  (`Evaluate`). Rules plug in through the two-method `engine.Rule`
  interface.

## Documentation site

The documentation is the pages in `docs/`, one Markdown file per topic,
written to read on GitHub as they are. The site is made of them with
[Material for MkDocs](https://squidfunk.github.io/mkdocs-material/):
`scripts/docs.awk` turns GitHub's alerts, `<details>` and HTML images into
what MkDocs reads, and `mkdocs.yml` puts the pages in order. The README is
the repository's front page and links to them.

```sh
scripts/docs.sh serve                          # preview at http://127.0.0.1:8000, in Docker
scripts/docs.sh build                          # the site in build/site
docker build --target docs -t tempeh-docs .    # the site served by nginx on port 80
docker build --build-arg DOCS=off .             # the image without the site the dashboard serves
```

A new page in `docs/` needs its place in `mkdocs.yml`'s nav;
`scripts/docs.sh` stops if one is missing. A link to another page names
its file (`quick-start.md#next-steps`), so it works on GitHub and on the site;
the strict build checks every one, anchors included.

**Diagrams** are ```mermaid blocks in the pages (GitHub draws them too).
`docs/assets/diagrams.js` draws them on the site in its colours, and opens
them and the screenshots larger on a click.

**Nothing from elsewhere.** The site loads nothing from other hosts: the
font, the search and the diagram renderer (mermaid, pinned by its checksum)
come with it, and its nginx sends a Content-Security-Policy that allows
nothing else.

**Caching.** Browsers keep Material's files, whose names carry a hash.
Everything else they ask for again on each load (a `304` while it has not
changed), so a new version never meets the last one's stylesheet.

**Hosting it.** Answer yes to the documentation in `./setup.sh` (with a
name, tempeh serves it through a route to the `docs` service), or use the
`docs` profile of `compose.yml.example`.

The pages live at `/architecture/` and link to each other relatively, so the
site also works under a path of another site. In front of it, for example in
nginx:

```nginx
location = /docs { absolute_redirect off; return 301 /docs/; }
location /docs/ {
    absolute_redirect off;            # redirects stay relative: no scheme or port of nginx's own
    proxy_pass http://docs:80/;       # the trailing slash takes /docs/ off
    proxy_redirect / /docs/;
}
```

Only the 404 page links from the root; for it, build the image with
`--build-arg DOCS_SITE_URL=https://example.com/docs/`.

> [!NOTE]
> Material for MkDocs reaches its end of life in May 2027. Its successor,
> [Zensical](https://zensical.org), reads the same `mkdocs.yml`.

---


# Challenges

Between a clean visitor and a clear attacker lies a grey zone: a headless
browser, a script that claims to be Chrome, a score that is suspicious but
not damning. Blocking it hits people; letting it through lets the scrapers
in. A challenge asks the client to prove that it runs a browser. That costs a
person a moment, once an hour, and a scraper a real browser per address.

```yaml
thresholds:
  challenge: 30    # 0 (the default): never challenge by score
  tarpit: 50
  block: 80

challenge:
  difficulty: 16   # leading zero bits: ~65,000 SHA-256 hashes, well under a second
  max_difficulty: 20   # riskier requests work longer, up to this (default difficulty + 4)
  difficulty_step: 20  # one bit more (twice the work) for every 20 points of score
  ttl: 1h          # how long a solved challenge counts
  method: work     # work: proof of work in JavaScript; wait: no JavaScript; either: both
  wait: 5s         # how long the wait holds the page
  key_file: /data/challenge.key   # created on first start; workers share it
  checks: enforce  # browser checks of the proof of work: enforce, shadow or off
  cookie: tempeh_clearance       # the clearance cookie's name
```

Rules can ask for one too, with `action: challenge` (also in a Sigma
`overrides` entry):

```yaml
  - id: search-from-mismatched-clients
    when: req.path_normalized.startsWith("/search") && client.ua_tls_mismatch
    action: challenge
```

All `challenge` settings but `key_file` and `private_tokens` apply on
reload. A value out of range stops the start or the reload:

| Key | Range |
|---|---|
| `difficulty` | 1 to 28 bits |
| `max_difficulty` | `difficulty` to 28 (default `difficulty` + 4, at most 28) |
| `difficulty_step` | at least 1 |
| `ttl` | at least 1m |
| `wait` | whole seconds from 1s to 30s |

## What the challenged client sees

A browser tab (a GET or HEAD navigation) gets a small page served by tempeh
itself, with no external resources and a strict CSP. It finds the proof of
work, posts it to `/.tempeh/challenge`, gets the clearance cookie and
reloads. Until the cookie expires, the client's challenge decisions become
allows. In the tested setup, Chromium solved difficulty 16 and had the page
in under half a second. Its look and words are yours: see [Pages](pages.md#pages).

Other requests without a clearance (fetches, API calls, form posts) get a
plain 403, since they can't run the page. A browser that loaded a page
first has the cookie for them too.

- **No JavaScript, no cookies.** The page says what it needs. It also
  notices a clearance that didn't come back (cookies blocked, or an address
  that changes between requests) instead of reloading forever.
- **Wrong answers.** A forged token, one issued to another client, or a
  wrong proof is blocked and adds `state.block_penalty` like any block. An
  expired one gets a fresh challenge.
- **Order.** allow, block, labyrinth, block by score, tarpit, tarpit by
  score, then challenge. A clearance only answers a challenge: a client
  scoring above the tarpit threshold is still tarpitted.

## Challenge difficulty

Riskier requests work longer. The proof of work grows with the request's
score: one bit more, twice the hashes, for every `difficulty_step` (20)
points, up to `max_difficulty` (`difficulty` + 4).

A request with score 0 gets `difficulty`, one with score 45 two bits more
(four times the work), one with 79 three more. A person pays this once per
clearance; a scraper rotating addresses pays it for every address, and more
the worse its requests look.

The decision's reason names the bits when they are above `difficulty`. The
wait without JavaScript stays as long as it is.

## Browser checks in the challenge

While it works, the page measures what a browser under automation tends to
give away and sends it with the answer. `checks` is `enforce` by default.

**Refused like a wrong answer:**

- `navigator.webdriver` is set (WebDriver, Playwright, Puppeteer);
- a headless Chrome in the user agent or its client hints;
- objects that drivers and test tools leave on the page (chromedriver's
  `cdc_`, Selenium, PhantomJS, Playwright, Puppeteer, Cypress).

**A second proof of work**, four bits harder (sixteen times the work, up to
24 bits), which then counts:

- the page's user agent differs from the request's;
- a Chromium browser without client hints over HTTPS;
- the client hints or `navigator.platform` name another operating system
  than the user agent;
- no languages, or another first one than `Accept-Language`;
- software rendering without a GPU (SwiftShader, llvmpipe);
- a Chrome user agent without `window.chrome`;
- no findings at all (a solver of its own).

All of it comes from the client, so a finding is evidence of automation,
never proof of a person. Clean findings earn nothing. A framework that does
not hide itself is refused, and one that does has to make its page agree
with its headers and pays more work on every address.

The checks leave out what privacy browsers change on purpose (canvas and
audio fingerprints, the time zone, plugins). So Tor Browser, Mullvad
Browser, LibreWolf, Brave and Firefox with `resistFingerprinting` pass as
themselves. A browser with one quirk (a Linux desktop without GPU drivers,
a user-agent switcher) works a few seconds longer.

Tested with headless Chromium 157: as it comes it is refused
(`navigator.webdriver`). With that hidden and a spoofed user agent it does
the second round (software rendering, no `window.chrome`).

Nothing measured is kept: the trace names what was found
(`challenge.automation`, `challenge.checks`). `shadow` only records what it
would have done, `off` measures nothing. The wait without JavaScript has no
checks.

## The clearance cookie

The cookie can't be passed around. Challenges and clearances are signed
(HMAC-SHA256) and bound to:

- the client's network: /24 for IPv4, /64 for IPv6, the circuit for a
  visitor of an [onion service](onion-services-tor.md#onion-services-tor);
- its TLS software: what of its hello stays as it is when a browser resumes
  a session or opens a WebSocket (the TLS version, the cipher suites, the
  signature algorithms, GREASE and the record size limit);
- its User-Agent;
- the host.

Copied into a script with another TLS stack or onto another machine, the
cookie is worthless, and one solved challenge doesn't clear a botnet. Where
a proxy hands on only the JA4 ([`ja4_header`](behind-a-cdn.md)), tempeh knows
the version and the cipher suites alone; over HTTP/3 many clients share those. It is
`HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS (also behind a trusted
proxy that sends `X-Forwarded-Proto: https`). The upstream never sees it.

**HTTP/3** is another handshake with other cipher suites, and nothing in it
says that it is the same browser. So a browser that takes up HTTP/3 after a
challenge solves one more, and the cookie then holds both: going back and
forth between HTTP/2 and HTTP/3 asks for nothing again. An answer sent over
the other transport than its challenge gets a new challenge and counts as
no failure. A WebSocket always comes over TCP: from a browser that has used
nothing but HTTP/3 so far it has no clearance yet, and a challenge rule
refuses it. Keep the paths of WebSockets out of such rules.

**Its name** is `tempeh_clearance`, or what `challenge.cookie` says, for
example a name that doesn't tell a visitor what guards the site. It must be
a cookie name (letters, digits and `` !#$%&'*+-.^_`|~ ``, at most 64) other
than the visitor cookie's. `__Host-` and `__Secure-` names are refused,
since browsers drop those over plain HTTP. A new name applies on reload and
ends the clearances given under the old one: those visitors solve one
challenge again.

**Several workers** must share `key_file`. Otherwise a client that moves to
another worker is challenged again; tempeh warns about it at startup.
A key you write into the file yourself should be 32 random bytes
(`openssl rand -hex 32`): every clearance is signed with it, so a short
one can be guessed from a single cookie. tempeh warns about one under 32
characters.

## The wait without JavaScript

With `method: wait` the page has no script. After `wait` it reloads itself
(a meta refresh) to `/.tempeh/challenge`, which sets the cookie and sends
the browser back where it was going. Coming back early is a wrong answer.
The cookie is bound the same way.

The wait proves less than the proof of work: only that the client reads
HTML and takes its time. It stops scripts that only fetch, not crawlers
that render pages.

`method: either` gives browsers with JavaScript the proof of work and those
without it the wait. A scraper can take the wait as well, so choose it
where visitors without JavaScript matter more: Tor Browser at its safest
level, text browsers, people who turn scripts off.

## What a challenge doesn't stop

A real browser solves it, and so does a headless one that hides itself
well, at the price of the harder round. A challenge raises the price of
scraping and stops simple scripts and careless automation, not an attacker
who drives a real browser on every address. Keep block and tarpit rules for
what is clearly malicious.

> [!IMPORTANT]
> APIs that scripts use need an allow rule, or to stay out of challenge
> rules: a challenge by score applies everywhere.

## Watching challenges

The dashboard shows a *challenged* figure and filter once challenges are
on. Also available:

- `tempeh ctl events -action challenge`;
- the `challenged` and `solved` counters in `ctl status`;
- on `/metrics`: `tempeh_requests_total{action="challenge"}`,
  `tempeh_challenges_solved_total`, `tempeh_challenges_failed_total`,
  `tempeh_challenges_automated_total` and `tempeh_challenges_harder_total`.

## Which browsers pass

A browser needs cookies, and for `work` JavaScript. The page computes
SHA-256 itself, without WebCrypto, so it also runs where pages are not a
secure context: plain HTTP and onion services. `wait` needs only a meta
refresh. A ✓ in the `work` column means the browser has the page in about a
second and the [browser checks](#browser-checks-in-the-challenge) find
nothing to add a round for.

| Browser | `work` | `wait` |
|---|---|---|
| Chrome, Edge, Opera, Vivaldi, Samsung Internet (desktop and Android) | ✓ | ✓ |
| Brave, also with Shields blocking fingerprinting | ✓. What it randomises (canvas, audio, WebGL readings) is not measured. | ✓ |
| Firefox, also with `privacy.resistFingerprinting` | ✓ | ✓ |
| Safari on macOS, iOS and iPadOS, and every browser on iOS | ✓, or none at all with a [Private Access Token](#without-the-wait-privacy-pass) | ✓ |
| Safari in Lockdown Mode | ✓, slower: JavaScript runs without its JIT | ✓ |
| Tor Browser, *Standard* | ✓ | ✓ |
| Tor Browser, *Safer* | ✓ over HTTPS and on onion services (`.onion` counts as secure). Plain HTTP sites get no JavaScript. | ✓ |
| Tor Browser, *Safest* | no JavaScript | ✓ |
| Mullvad Browser, LibreWolf | ✓ | ✓ |
| A Linux desktop without GPU drivers | a second round: software rendering (llvmpipe) | ✓ |
| A user-agent switcher, JShelter, or another extension that changes `navigator` | often a second round: the page's user agent or platform differs from the request's | ✓ |
| NoScript, or JavaScript turned off | no JavaScript | ✓ |
| lynx, w3m | no JavaScript | ✓ if it follows the refresh and accepts the cookie |
| Headless Chromium, Playwright, Puppeteer, Selenium | refused. Tested with headless Chromium 157. Hidden well, it gets a second round. | ✓: the wait proves less |
| curl, wget, scripts | can't run the page | fetches without a clearance get a 403 |

lynx shows the refresh as a link: follow it once the wait is over, since
earlier is a wrong answer.

Chromium over HTTPS sends client hints, and the checks expect them there.
Over plain HTTP, such as an onion service, they are not asked for, so
Brave's Tor windows pass as they are. Visitors without JavaScript get the
wait only with `method: wait` or `either`. With `work` alone the page asks
them to turn JavaScript on.

Not every row is tested by hand. A row without a test follows from what
that browser sends to the checks. If a browser fails where this table says
it passes, the trace names the finding (`challenge.checks`).

## Without the wait: Privacy Pass

Safari on iOS 16, iPadOS 16 and macOS Ventura and later can prove it is a
real device without anyone solving anything: Apple's *Private Access
Tokens*, which are Privacy Pass (RFC 9576 to 9578). The device's Apple
account vouches for it to an issuer, the issuer signs a token, and the
site learns only that the token is valid. It doesn't learn who the
visitor is, and the issuer doesn't learn which site it was for.

```yaml
challenge:
  private_tokens:
    issuers: [issuer.example.net]   # the issuers whose tokens you take
    max_age: 5m                     # how long a challenge's token is taken
```

`private_tokens` is read at startup. `issuers` are the issuers' server
names; `max_age` is 1m to 1h. Their keys are fetched over https from
public addresses only, a redirect included, and not through a proxy
from the environment: never tempeh's own host, a
private network or the cloud's metadata. Only tempeh.yaml sets them; a
[restore](backup-and-restore.md#putting-sections-back) leaves them as
they are.

### How a Private Access Token is redeemed

With issuers set, a challenge is a 401 with a `WWW-Authenticate:
PrivateToken` challenge per issuer, carrying the issuer's key, and with the
challenge page as its body. Safari fetches a token and sends the same
request again with `Authorization: PrivateToken`. tempeh verifies it, lets
the request through and sets the clearance cookie, as a solved proof of
work does. The visitor sees nothing.

Every other browser, and Safari without a token, gets the page and solves
the proof of work as before. API clients built on Apple's URLSession answer
the challenge too.

A reverse proxy asking tempeh (an auth request) passes no 401 on to the
browser, so there the challenge stays the page.

### Which tokens tempeh takes

Only publicly verifiable tokens (type 2, Blind RSA 2048): tempeh needs the
issuer's public key, not the issuer. It reads the keys from the issuer's
directory (`/.well-known/private-token-issuer-directory`) and again every
hour; an issuer is offered once its keys are in. The signature is
RSASSA-PSS with SHA-384, checked against the RFC's test vector.

A token is bound like a challenge. It answers a challenge whose redemption
context tempeh derives from what a [clearance](#the-clearance-cookie) is
bound to, and from the time (`max_age`), and names the host as
its origin. A token fetched by one client is worth nothing to another, and
nothing after two `max_age` windows. A token counts once on a worker.
tempeh stores no state for any of it.

### Which issuers

Apple's attester issues tokens only for issuers Apple accepts, and those
issuers decide which sites may use them. Cloudflare and Fastly ran issuers
for this, and Cloudflare's demo issuer (`demo-pat.issuer.cloudflare.com`)
is there for testing. A production issuer is an arrangement with its
operator. tempeh offers what you list and checks it; it does not pick an
issuer for you.

**Watching it.** `challenge.private_token` in the trace,
`tempeh_private_tokens_redeemed_total` and
`tempeh_private_tokens_refused_total` on `/metrics`, `tokens` in
`ctl status`.

---


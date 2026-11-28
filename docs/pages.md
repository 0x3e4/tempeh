# Pages

tempeh answers some requests itself: the challenge, a block, and an error
when the upstream doesn't answer. A browser that navigates gets a page;
scripts and API calls get a line of text. tempeh can also show its error
page in place of the upstream's errors. A block also carries, out of sight
on the page and at the end of the line, a notice to AI agents
([The agent canary](ai-bots-and-agents.md#the-agent-canary)). Every page
can wear your site's look and speak your visitors' language, for all hosts
and per host:

```yaml
pages:
  site_name: Example Shop
  logo: /etc/tempeh/logo.svg       # PNG, JPEG, GIF, WebP or SVG, up to 64 KB
  lang: en                         # the language of texts
  font: sans                       # sans, serif or mono, the system's own
  light: {background: "#f6f5f1", text: "#1d1d1b", muted: "#5c5b56", line: "#d9d7cf", accent: "#2f6f3e", error: "#a8261d"}
  dark:  {accent: "#7cc48a"}       # each color can be set alone
  texts:
    title: Checking your browser
    message: This site makes sure a browser is visiting. It takes a moment, then the page loads by itself.
    blocked_title: Request blocked
    blocked_message: |
      This site did not accept the request.

      If you think that is a mistake, contact us and give the reference below.
    # also: noscript, no_cookies, failed, unreachable, reference, and the
    # error pages' not_found_*, denied_*, unavailable_*, server_error_*,
    # error_* (_title, _message) and home
  errors: [502, 503, 504]          # the upstream's errors a page load gets tempeh's page for; default: none
  translate: true                  # in the visitor's language (Accept-Language), where there are texts
  translations:                    # your own texts in other languages, text by text
    de:
      blocked_message: |
        Diese Seite hat die Anfrage nicht angenommen.

        Wenn Sie das für einen Fehler halten, schreiben Sie uns und nennen Sie die Referenz unten.
  links:                           # at the foot of every page, up to 8
    - {text: Contact, url: "mailto:help@example.com"}
    - {text: Privacy, url: "https://example.com/privacy"}
  hosts:
    shop.example.com:              # or *.example.com for every subdomain
      site_name: Example Outlet
      light: {accent: "#8a3b12"}
```

**tempeh's look by default:** its amber on warm dark (and the same warmth
in light), its logo and its name. `logo: none` and `site_name: ""` take
them off; your own logo and name replace them.

**Every visitor reads the reference**, the request id, so they can quote
it when they write to you: `tempeh ctl why <id>` shows what happened.

## Page texts

Each page has texts of its own under `texts`:

| Page | Texts |
|---|---|
| the challenge | `title` (heading and tab title), `message`, `noscript` (JavaScript is off), `no_cookies` (the cookie did not stick), `failed` (the answer was refused), `unreachable` (the answer could not be sent) |
| the blocked page | `blocked_title`, `blocked_message` |
| the error pages | `not_found_*`, `denied_*`, `unavailable_*`, `server_error_*`, `error_*` (each `_title` and `_message`), `home` |
| a [shared link](sharing-a-decision.md#sharing-a-decision) | `share_title`, `share_message`, `share_button`, `share_gone_title`, `share_gone_message` |
| every page | `reference`, the label of the request id |

## Settings, not markup

Every page is seen by visitors of every host behind tempeh, so a theme
can't add HTML, CSS or scripts:

- texts are escaped (a blank line starts a paragraph);
- colors are hex values;
- fonts are one of three;
- links are `http`, `https` or `mailto`.

The logo is read from a file and embedded in the page, so the pages still
load nothing from elsewhere and keep their strict CSP. An SVG logo is shown
as an image: scripts in it don't run.

The settings are checked like the rest of the configuration. A wrong
color, an unknown key, a missing logo file or a `javascript:` link stops
the start or the reload, with the field named. A reload applies the theme
and re-reads the logos.

## Pages in the visitor's language

With `translate`, on by default, the pages follow the browser's
`Accept-Language`. tempeh brings texts in English, German, Spanish, French,
Italian, Japanese, Dutch, Polish, Portuguese, Swedish and simplified
Chinese. `translations` adds languages (`pt-BR`, `cs`, …) or changes single
texts in one.

- A text left at its default is translated.
- A text you changed stays as you wrote it, in every language, until
  `translations` has it in that language.
- `lang` is the language of `texts`. Browsers that ask for none of the
  languages get it.
- The plain-text answers to scripts and API calls stay in English.

## Page settings per host

Overrides under `hosts` start from the settings for all hosts, not from
each other. An exact host wins over `*.domain`, the closest domain over a
farther one. A language under `translations` in an override replaces that
language's entry for all hosts.

## tempeh's error pages

When tempeh can't reach the upstream, a page load gets the "unavailable"
page with 502, or 504 when the upstream took too long to answer. `errors`
lists the upstream's statuses that a page load gets tempeh's page for as
well:

| Status | Page | Link to the start page |
|---|---|---|
| 404, 410 | not found | yes |
| 403 | denied | yes |
| 502, 503, 504 | unavailable | no |
| other 5xx | server error | no |
| other 4xx | error | yes |

- **Only page loads.** A request counts as one if it is a `GET` or `HEAD`
  with `Sec-Fetch-Mode: navigate`, or, from a browser that doesn't send
  that header, `Accept: text/html`. `fetch()`, API clients and images keep
  the app's answer, so an app that reads its own 404 or 422 keeps working.
- **Status and headers stay**, such as `Retry-After`, `Set-Cookie` and
  `Strict-Transport-Security`. Only what describes the body goes with it
  (`Content-Type`, `Content-Length`, `ETag`, `Cache-Control`, `Link`, the
  app's CSP).
- **Not 401 and 407**: they ask the browser for a login.
- **Per host**: an app with error pages of its own keeps them with
  `hosts: {app.example.com: {errors: []}}`.
- **In auth-request mode**, tempeh never sees the responses: the proxy's
  `error_page` stays in charge.

## The page editor

**The dashboard** has an editor with a preview, under *configure* →
*pages*. Pick a host and a page: the challenge, the blocked page, an error
page by its status, the shared link and its report, the link gone.

The fields are that page's texts first, then what every page shares (name,
language, font, colors and the links at the foot). The preview beside them
shows it in light and dark and as a visitor asking for a language sees it.
Texts of the other pages keep what you typed while you look at another.

Then *save to tempeh.yaml*, where tempeh may [write its config
file](changing-things-from-the-dashboard.md#written-into-tempehyaml): for every host key by key, for one host its
override whole. Elsewhere copy the YAML it writes: the drafts go through
the same checks as the configuration, and nothing changes until the YAML
is in `tempeh.yaml` and tempeh reloads.

<p align="center">
  <img src="dashboard-pages.png" alt="The page editor in the dashboard: the page tabs over both columns, the challenge page's texts, then name, language, font, colors and links for every page, a preview of the challenge page, and the YAML it writes" width="100%" />
</p>

---


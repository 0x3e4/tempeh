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
  template: split                  # minimal (default), split or panel
  contact:                         # the card of split and panel
    phone: "+43 1 234 56 78"
    email: help@example.com
    link: {text: All contacts, url: "https://example.com/support"}
  footer: "© {year} Example Shop"  # the line at the foot of split and panel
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
  from_site: [colors, font]        # taken from each host's own start page; also logo, name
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
| the [waiting room](waiting-room.md#waiting-room) | `room_title`, `room_message`, `room_ahead` (`{n}`), `room_next`, `room_wait` (`{minutes}`); by lot `room_lot`, `room_drawing` (`{n}`); before an event `room_prequeue`, `room_shuffle`, `room_opens` (`{minutes}`); with no queue `full_title`, `full_message` |
| every page | `reference`, the label of the request id |
| the contact card | `contact_title`, `contact_message`, `contact_hours` (a line each, `Mon–Fri: 9:00–17:00`) |

## Templates

`template` sets the layout of every page: the challenge, a block, the
error pages, the waiting room and a shared link. All three are built in
and use the same colors, font, logo and texts.

| Template | Looks like |
|---|---|
| `minimal` | the page alone, small and centered (the default) |
| `split` | the logo above; the status big, the page beside a contact card; a footer below |
| `panel` | a panel in the accent color with the logo and the status big; the page and the contact card beside it |

<p align="center">
  <img src="pages-templates.png" alt="The 404 page as split and as panel: split with a big 404, the heading over a rule, the start page button and a contact card with phone, email and office hours on the right; panel with the logo and a big 404 on an amber panel, the page and the contact card beside it" width="100%" />
</p>

On a narrow screen both stack: the contact card goes under the page, and
`panel`'s panel becomes a band at the top.

**The contact card** shows on `split` and `panel` once it has something
to show: `contact.phone`, `contact.email`, `contact.link`, or office hours
in `texts.contact_hours`. Its heading and message (`contact_title`,
`contact_message`) come in tempeh's languages like the other texts. The
office hours take a line each, and the part before `: ` is the label:

```yaml
pages:
  texts:
    contact_hours: |
      Mon–Thu: 8:00–17:00
      Fri: 8:00–14:30
  translations:
    de: {contact_hours: "Mo–Do: 8:00–17:00\nFr: 8:00–14:30"}
```

The phone becomes a `tel:` link of its digits, the email a `mailto:` link
of the plain address. Both are checked like the rest: a phone number of 3
to 20 digits with spaces, `+ ( ) . / -`; an address with no name, query
or percent sign.

**The footer** is one line at the foot of `split` (beside the links) and
in `panel`'s panel; `{year}` in it is the current year. `minimal` shows
neither the card nor the footer, so a theme can switch back without
losing them.

The decoration (tiles on `split`, rings on `panel`) is drawn in the
theme's colors and is the same for every site. Windows' high contrast
mode leaves it out.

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

Overrides under `hosts` start from the settings shared by every host, not from
each other. An exact host wins over `*.domain`, the closest domain over a
farther one. A language under `translations` in an override replaces that
language's entry for all hosts.

## The site's own look

With `from_site`, the pages of each host look like the site behind them.
tempeh reads the host's start page and takes what the list names:

| Part | Read from |
|---|---|
| `colors` | the body's and root's colors in the stylesheets, custom properties such as `--primary` and `--background`, `theme-color`, the web app manifest |
| `font` | the body's font family, as sans, serif or mono |
| `logo` | the manifest's icons, `apple-touch-icon`, the page's icons; up to 64 KB |
| `name` | `og:site_name`, `application-name`, the manifest's name, else the end of the title |

Logo and name only come from the site when you list them, for all hosts
or for one:

```yaml
pages:
  from_site: [colors, font]
  hosts:
    shop.example.com: {from_site: [colors, font, logo, name]}
    app.example.com: {from_site: []}        # tempeh's look, or yours, here
```

**What wins.** A setting a host's own entry sets wins over the site's. The
site's win over the settings shared by every host, and those over tempeh's
defaults. So `light: {accent: ...}` under a host keeps that accent and
takes the rest from the site.

**Readable on every site.** Text, secondary text, accent and error keep a
contrast of 4.5:1 or more on the background: tempeh darkens or lightens a
color, keeping its hue, until it does. Text the site sets unreadable on
its own background leaves the theme's background and text in place.
Rules under `prefers-color-scheme: dark` or a dark class (`.dark`,
`[data-theme=dark]`) make the dark scheme; a site without them shows the
same in dark, and so do its pages.

**How tempeh reads it.**

- In the background, never while a visitor waits: the first time, after a
  reload that asks for more, about once a day, and on the dashboard's
  *read again*. A failed read keeps the last good look and tries again
  after 5 minutes, then longer.
- Through the host's own upstream, as a visitor's `GET /` would go, with
  no cookies or credentials: what an anonymous visitor gets. Redirects,
  stylesheets, the manifest and icons are followed on the same host only,
  at most 16 requests a read. A start page that sends you to a login
  elsewhere has no look to read.
- Only checked values reach a page: hex colors, a name of plain text up to
  100 characters, an image `logo` accepts, one of the three fonts. No CSS,
  markup or address of the site does, and the pages keep their strict CSP.
- Kept in `site-looks.json` beside the bans file, so a restart with the
  upstream down still has the look. Each worker reads for itself.
- Hosts named in `hosts`, `routes` or `pages.hosts`, or added on the
  dashboard, are always read. Others tempeh serves, under a `*.domain`
  or any name where `hosts` is empty, are learned when they serve a page:
  one every 10 seconds, at most 100, forgotten after a week unseen. A
  client that makes up names under a catch-all can take those places:
  name the hosts that matter.
- A hostile page can't keep tempeh busy: a read takes at most 30
  seconds, stylesheets are read up to a fixed amount of work, and a page
  past 1 MB (once unpacked) is cut.

A name or logo from the site shows on pages anyone can see, the login
page and blocks included. Behind single sign-on, that tells strangers
which app sits there.

Utility CSS that colors the body through classes (`<body class="bg-white">`)
is read when the class's rule is in the stylesheet. Colors set by script
at runtime, and stylesheets on another host such as a CDN, are not read:
set those colors yourself, under the host.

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

The fields are that page's texts first, then the layout (the template,
and for `split` and `panel` the footer and the contact card), then what
every page shares (name, language, font, colors and the links at the
foot). The preview beside them
shows it in light and dark and as a visitor asking for a language sees it.
Texts of the other pages keep what you typed while you look at another.

Under *from the site* you tick what the pages take from the host's start
page. For one host the editor shows what the last read found and from
where, and the preview shows the pages with it. *Read again* reads it now.
*Keep as fixed values* puts the site's name, font and colors into the
fields as the host's own, to save; the logo stays read from the site,
since logos are files.

Then *save to tempeh.yaml*, where tempeh may [write its config
file](changing-things-from-the-dashboard.md#written-into-tempehyaml): for every host key by key, for one host its
override whole. Elsewhere copy the YAML it writes: the drafts go through
the same checks as the configuration, and nothing changes until the YAML
is in `tempeh.yaml` and tempeh reloads.

<p align="center">
  <img src="dashboard-pages.png" alt="The page editor in the dashboard: the page tabs over both columns, the challenge page's texts, then name, language, font, colors and links for every page, a preview of the challenge page, and the YAML it writes" width="100%" />
</p>

---


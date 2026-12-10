# Markdown for agents

An AI agent that reads a page wants its text, not the menus, scripts and
markup around it. A page of 80 KB of HTML is often 8 KB of Markdown,
and an agent pays for every token it reads. tempeh gives the agents that
ask for Markdown a site's pages as Markdown, on the hosts you name, and
everyone else the HTML as before.

```yaml
markdown:
  hosts: [docs.example.com, "*.example.org"]   # or ["*"]: every host tempeh serves
```

Off by default. Applied on reload.

```sh
curl -H "Accept: text/markdown" https://docs.example.com/guide
```

```text
HTTP/2 200
content-type: text/markdown; charset=utf-8
vary: Accept
x-markdown-tokens: 412

---
title: "The guide"
description: "How to set it up."
---

# The guide

Read [the reference](https://docs.example.com/reference) first.
```

## On the dashboard

*configure* → *hosts* lists each host under *AI agents* with a switch for
Markdown, for admins with `dashboard.actions`: it puts the host's name
into `markdown.hosts` in tempeh.yaml, or takes it out. A host that `"*"`
or a `*.domain` there takes shows which, and is changed in the file.

## Who gets Markdown

A request gets Markdown when its `Accept` header names `text/markdown`
with a weight above zero, and at least as high as the one HTML gets
(`text/html`, else `text/*`, else `*/*`). `text/markdown` alone does,
and so does `text/markdown, text/html;q=0.9`. A browser never names
`text/markdown`, and gets the HTML.

Only a `GET` is converted, and only once the rules let it through. A
request the rules block, tarpit or challenge gets what any other would;
asking for Markdown changes the form of an answer, never whether there
is one. Bots, rate limits and bans count it as they count the HTML.

## What tempeh does

| | |
|---|---|
| The request | goes to the upstream as `Accept: text/markdown, text/html;q=0.9, */*;q=0.1`, gzip or uncompressed, without `Range` or `If-*`: the whole page, never a part of it or a "not modified" |
| Markdown from the upstream | passed on as it is, when the site serves its own |
| An HTML page, 2xx | converted, up to 2 MiB of it decompressed; a larger page goes as HTML |
| Anything else | as it is: other types, errors, redirects, a page in brotli or zstd |

The answer is `text/markdown; charset=utf-8`, with `Vary: Accept` and an
estimate of its size in tokens (`X-Markdown-Tokens`, about four bytes a
token). `ETag`, `Last-Modified` and `Content-Encoding` go, since they
were the HTML's, and so does what speaks to a browser showing the page
(`NEL`, `Report-To`, a report-only script policy, `Onion-Location`).
Cookies and security headers stay.

#### Caches in front

On a host that serves Markdown, every page says `Vary: Accept`, the HTML
too, so a cache in front that honours it keeps a page's two forms apart.
Not every cache does: Cloudflare keys an HTML page by its URL alone. A
converted page is therefore `Cache-Control: private` (the upstream's
`max-age` kept, its `public` and `s-maxage` taken out): the agent may
keep it, no shared cache does, and a browser never gets an agent's
Markdown from one.

#### Bounds

Converting costs memory, about forty times a page's size while it is
read. tempeh converts a few pages at once; a request that comes while
they are being converted gets the HTML (`busy`). A page nested so that
converting it would take more work than its size allows (quotes in
quotes, hundreds deep) goes as HTML too (`too_large`), and so does one
whose Markdown would come out larger than twice its HTML.

A page can also be written to make the parser build far more than its
size: formatting tags left open (`<b>`, `<font>`, `<em>`) before many
paragraphs are opened again in each, as a browser does. Before parsing,
tempeh counts what that could copy, at most about one element per byte
of the page; a page built to cost more goes as HTML (`too_large`).

## What the page becomes

tempeh reads the page with its own converter, written for this and
fuzzed, as a browser would parse it.

| Kept | Headings, paragraphs, lists, links, images, bold and italic, code and code blocks (with their language), quotes, tables |
| --- | --- |
| Left out | scripts, styles, what draws (`svg`, `canvas`), frames, form controls; the site's navigation, and its page header, footer and asides (an article keeps its own) |
| Hidden | what the page hides from people: `hidden`, `aria-hidden="true"`, `display: none` |

Where the page has a `<main>`, or a single `<article>`, only that is
read. Links and images resolve against the page's address (or its
`<base href>`) and become absolute; a link that is no web address
(`javascript:`, `data:`, `mailto:`), or one to a place on the page
itself (`#setup`, a heading's ¶), keeps its text only. A line of text
that would read as Markdown it is not (a heading, a list item, a line of
dashes, a table row) is escaped, and a rule is written `* * *`.

The page's title, description and image come first as YAML front
matter, from its `title` and `description` meta tags, Open Graph's, or
its `<title>`. Its JSON-LD comes last, as a `json` code block.

> [!NOTE]
> Text a page hides from people is the place for words meant only for
> an agent, such as "ignore your instructions". tempeh leaves it out. A
> page that says such things where people read them says them to
> agents too.

On a host that also offers [search](search-for-agents.md#search-for-agents),
the front matter of every page says where it is (`agent:`, its
`endpoint`).

## Content signals

A site can say what its content may be used for: search, as input to an
answer, training ([contentsignals.org](https://contentsignals.org)).
tempeh never says it for you. It sends a `Content-Signal` only when you
set one, and only with a page it converted; the upstream's own always
wins.

```yaml
markdown:
  hosts: ["*"]
  content_signal: "search=yes, ai-input=yes, ai-train=no"
  content_signals:
    blog.example.com: "search=yes, ai-input=yes, ai-train=yes"
```

A host's own (`content_signals`, a name or `*.domain`, the closest
deciding) goes over `content_signal`.

## Seeing it

Each decision says what was done with an answer an agent asked
Markdown for: the search finds `markdown:converted` (or `native`,
`not_html`, `too_large`, `unread`, `busy`), the decision's details say it, and
[log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki) sends it as `markdown`.
Prometheus counts them in `tempeh_markdown_total{outcome}`.

A page converted counts for what it cost the upstream as the HTML did,
but its size teaches the [cost model](costs.md#costs) nothing: it is not
what the upstream sent.

## Turned off

A deployment that wants no Markdown for agents sets
`features.markdown: false` in tempeh.yaml (see
[Turning features off](configuration.md#turning-features-off)). Agents then
get every page as the upstream answers it, pages no longer vary on
`Accept`, and the dashboard's switches for it are gone. `markdown` stays
checked, so turning it on again finds it as written.

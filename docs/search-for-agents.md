# Search for agents

An agent that wants to know what a site says about something would
otherwise crawl it, page by page, through the same rules as everyone. A
site that offers search answers it in one request: tempeh crawls the
hosts you name as an anonymous visitor would see them, keeps their pages
as Markdown in pieces, and answers `/.well-known/search` with the pieces
that match best, each with its page's address.

```yaml
agent_search:
  hosts: [docs.example.com]
```

Off by default. Applied on reload, but `dir`.

```sh
curl "https://docs.example.com/.well-known/search?q=install+with+docker"
```

```text
---
query: "install with docker"
results: "2"
---

## 1. [Install › With Docker](https://docs.example.com/install)

Run tempeh with `docker compose up`. ...
```

## On the dashboard

*configure* → *hosts* lists each host under *AI agents* with a switch for
search, for admins with `dashboard.actions`: it puts the host's name into
`agent_search.hosts` in tempeh.yaml, or takes it out, and the first crawl
starts within a minute. Beside it stands the host's index: its pages and
pieces, when it was built, why the last crawl or its file failed, and
*crawl now*.

## Asking

| | |
|---|---|
| `GET /.well-known/search?q=...` | the query in the address |
| `QUERY` or `POST` | the query as the body: plain text, or `{"q": "..."}` (`application/json`), 4 KB at most |
| `n=` | how many results, up to 10 (the default) |
| `Accept: application/json` | `{"query", "results": [{"url", "title", "heading", "text"}]}` instead of Markdown |
| No query | how to search the site, as Markdown or JSON |

The answer is the pieces of pages, not an answer written for the
question: the agent reads them and answers itself. Each piece is about a
thousand tokens of a page, under the headings it stands under, ranked by
BM25, the best first. Before the first crawl of a host is
done, a search gets 503 with `Retry-After`.

A search is a request like any other: the rules judge it first, rate
limits count it, a client tempeh blocks is blocked. Only once they let it
through does tempeh answer it, from its index; the upstream never sees
it.

An answer holds only pages the client asking may read. The crawl read
them as an anonymous visitor, but a rule may keep a page from some
clients: by their network, their country or their bot category, or
behind a challenge. For each page among the hits, the rules judge the
client's own request as a GET of that page, as the rule tester does,
with nothing counted, with the backend the page's route takes, and
with what an OpenAPI document says of that GET (`api.unknown`,
`api.violations`). A
page they would block, challenge, tarpit or send into the labyrinth is
left out, and the answer fills up with the hits that come after it,
from as far down as it takes, up to 32 pages judged. A challenge the
client already solved counts here as it does on the page itself.

So how many results a client gets does not tell it whether a few pages
it may not read hold a word it guessed. An answer gives no score, as
BM25 reckons over the whole site. A query counts its first 16 words,
whether the site has them or not. Some traces stay: an answer is cut
short once 32 pages are judged, those the client may read included, so
one whose best matches are some 30 pages it may not read gets fewer
results; the order of the results comes from the whole site; and a
word on pages it may not read costs a dry run of the rules for each,
which takes time.

## The crawl

tempeh reads each host from the upstream a visitor's request reaches,
under the name `tempeh-search`, without cookies or anything of a
visitor's, so no page a person signed in sees goes into the index.

It reads only what an anonymous visitor from outside may read:

- **tempeh's rules first.** Before each fetch, the rules judge it as a
  request from outside (nothing counted, as the rule tester asks), with
  what an OpenAPI document says of it. A page they would block, or send
  into the labyrinth, is not read: a path kept to an office's addresses
  or a country stays out of the search.
- **From outside, to the upstream too.** The fetch carries
  `X-Forwarded-For` and `X-Real-IP` of `192.0.2.10`, an address of no one,
  so an app that opens a page to its own network or to tempeh's address
  (Apache's `Require local`, an admin page for private networks) does not
  open it to the crawl.

| | |
|---|---|
| Starts at | the start page, and the sitemaps robots.txt names (or `/sitemap.xml`; an index of sitemaps one level deep) |
| Follows | links of each page on the same host, breadth first, without their query (a calendar makes endless pages of one); a sitemap's addresses keep theirs |
| Leaves out | what robots.txt disallows for `tempeh-search` (or `*`), pages with `noindex` (meta tag or `X-Robots-Tag`), links of pages with `nofollow`, other types than HTML, files by their name (images, PDFs, archives) |
| Reads | each page as [Markdown for agents](markdown-for-agents.md#what-the-page-becomes) makes it: the content, without navigation, frame or what the page hides |

```yaml
agent_search:
  hosts: [docs.example.com, shop.example.com]   # names, not *.domain: a crawl starts at a name
  max_pages: 10000   # pages of a host read
  depth: 5           # links followed from the start page or a sitemap
  rate: 2            # pages a second asked of the upstream
  every: 24h         # each host crawled again
  dir: ""            # default: agent-search next to state.bans_file
```

The indexes need a place on disk. With neither `dir` nor
`state.bans_file` there is no search; tempeh says so when it starts and
`tempeh check` does, too.

robots.txt is read as RFC 9309 has it: none (a 4xx) allows everything,
one that cannot be read (a 5xx, no answer) allows nothing and the crawl
waits, a redirect on the host is followed. A path is checked against it
as it is fetched: `/%61ccount/` is `/account/`. Where
[`robots.hosts`](ai-bots-and-agents.md#your-own-robotstxt-lines) gives the host
lines of its own, the crawl reads the file tempeh answers, those lines
included.

A crawl that reads no page (the upstream down, everything disallowed)
keeps the index there was, and is tried again after an hour. An index
holds 64 MiB of text at most; a site larger than that has the pages read
until then. To keep part of a site out:

```text
User-agent: tempeh-search
Disallow: /account/
```

Workers that share a data directory crawl a host once between them and
each read the index the one that crawled wrote. On several hosts, each
crawls its own.

## Where agents find it

tempeh does not touch a page's HTML. It says where the search is where
an agent looks:

| | |
|---|---|
| A page of the host | `Link: </.well-known/search>; rel="search"; type="text/markdown"` |
| A page asked as [Markdown](markdown-for-agents.md#markdown-for-agents) | front matter with `agent:` and its `endpoint`, `method` and `instructions` |
| `/.well-known/search` itself | without a query, how to search |

## How it ranks

Words are what the index keeps, lower case, by their letters and digits;
writing without spaces between words (Chinese, Japanese, Korean, Thai)
by each pair of characters in a row, so a word of two finds its text. In
a large index (a thousand pieces and more), a word that stands in more
than half of them says little of any and is left out of the score, unless
the query has no other: a query of common words stays cheap to answer.
The search for agents goes further, as an answer there must not change
with what pages a client may not read hold. Where the other words find
too few pieces a client may read, its answer is scored again with
every word and fills up from there, and a query of common words alone
is scored with every one of them. So a word only on pages it may not
read can neither empty the answer nor change which common words count.

## What it holds

Only what an anonymous visitor reads goes in: index only what you want
found. The index is a file per host (`<host>.jsonl.gz`) of its pieces,
100 000 and 64 MiB of text at most; it is read back at the start. An
onion service's pages are addressed by `http`, the others' by `https`.

## Admin API

| Call | Role | What |
| --- | --- | --- |
| `GET /v1/agent-search` | viewer | each host's index: its pages and pieces, when it was built, how the last crawl went, and why its file did not read if it did not |
| `POST /v1/agent-search/{host}/crawl` | admin | crawl the host again within a minute |

## Turned off

A deployment that wants no search for agents sets
`features.agent_search: false` in tempeh.yaml (see
[Turning features off](configuration.md#turning-features-off)).
`/.well-known/search` then goes to the upstream like any path, pages no
longer link to it, the crawler stops (one under way too, its index not
written), and the dashboard and the admin API show nothing of it. The
indexes stay on disk, so turning it on again searches at once, with
what they held until the next crawl.

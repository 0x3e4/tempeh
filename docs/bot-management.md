# Bot management

The dashboard's *bots* page, `/v1/bots` and `tempeh ctl bots` say what
happens to the clients that name a bot, by category. Each category takes
one of:

| Setting | Verified bots | The others |
| --- | --- | --- |
| *rules decide* (the default) | the rules decide | the rules decide |
| `allow` | allowed, past any rule | the rules decide |
| `verified` | allowed, past any rule | blocked |
| `challenge` | challenged | challenged |
| `block` | blocked | blocked |

The categories, with their keys: search engines (`search_engine`), AI
crawlers (`ai_crawler`), AI assistants (`ai_assistant`), AI agents
(`ai_agent`), SEO crawlers (`seo`), monitoring (`monitoring`), tools
(`tool`) and scanners (`scanner`).

*Verified* is `client.bot_verified`: the address is the operator's, by its
published ranges or DNS, or a Web Bot Auth signature checked out (see
[AI bots and agents](ai-bots-and-agents.md#ai-bots-and-agents)).

How a setting combines with the rest:

- Challenge and block never soften what the rules decided.
- An enforced allow rule that matched still wins, as it does over attack
  mode. A bypass waives them like everything else.
- The decision lists the setting as `bots.<category>`.

Settings are `bots.categories` in tempeh.yaml (`ai_crawler: challenge`),
[written there](changing-things-from-the-dashboard.md#written-into-tempehyaml) where tempeh may write its config
file. Elsewhere they are kept in `bots.json` next to `state.bans_file`,
shared by all workers. Either way they take effect at once. A category or
setting tempeh doesn't know in `bots.categories` stops the start or the
reload.

The page also lists the bots that came, with their operator and how many of
their requests were verified. Many requests that are *not verified* under a
name that can be checked are others borrowing it. A false Googlebot is
refused [by a rule](ai-bots-and-agents.md#a-false-googlebot). A bot tempeh cannot check
says *no check*. `tempeh ctl bots known` lists the bots tempeh recognizes.

## Bot score

`client.bot_score` says how likely a request is automated, from 0 to 100,
apart from the risk score the rules add up. A client that names a bot or a
tool scores 100, verified or not. Every other client starts from what its
User-Agent says:

| User-Agent | Starts at |
|---|---|
| none | 95 |
| neither a browser nor a known bot | 70 |
| a browser | 10 |

Then it gains for what doesn't fit a browser, and loses for coming back.
The score stays within 0 to 100:

| Signal | Points |
|---|---|
| a handshake that is not the browser's | +45 |
| another operating system's TCP stack | +30 |
| an HTTP/2 stack that is not the browser's | +30 |
| each thing the browser always sends and the request lacks | +15, at most +35 |
| no `Accept-Language` | +15 |
| a hosting network | +20 |
| a relay in front of it | +10 |
| more than 120 requests a minute | +15 |
| more than 60 paths a minute | +15 |
| came back with the visitor cookie | -15 |
| solved a challenge earlier | -30 |

The bots page shows the requests by score band, in five bands of 20
(0-19 up to 80-100).

```yaml
- id: challenge-likely-bots
  when: client.bot_score >= 60 && !client.bot_verified && req.path_normalized.startsWith("/shop")
  action: challenge
```


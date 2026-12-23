# Contributing

Bug reports and pull requests are welcome. Report a security hole
privately instead, see [SECURITY.md](SECURITY.md).

## A rule for the community

Rules others can use live in [`rules/community/`](rules/community), a file
for each topic: one application, one kind of attack. Anyone running tempeh
can [subscribe to them](docs/subscribing-to-rules.md#rules-from-the-community).

1. Write the rule on your own tempeh and let it run in shadow for a while.
2. On the *Rules* page press *pass on*, then *everyone, through GitHub*.
   GitHub opens with the finished file. Or add the rule to a file that is
   there, or a new one, by hand.
3. Say in the pull request what the rule finds and what it might hit by
   mistake.

A file starts with a comment that says what it is for. Subscribers see its
first paragraph.

```yaml
# For sites that run Shopsoft: requests that only an attack sends.

rules:
  - id: shopsoft-export
    title: Shopsoft order export without signing in
    # Where this is from, and why an ordinary request does not look so.
    when: req.path_normalized == "/export.php" && !("cookie" in req.headers)
    action: block
```

Check it as the pull request will:

```sh
go run ./cmd/tempeh rules check -own policies rules/community
```

### What is not taken

| | |
| --- | --- |
| **Letting in, lowering the score, reporting** | whom to trust or report is up to each site |
| **Addresses and networks of clients** | they change hands; publish them as a list for [`feeds`](docs/sigma-rules.md#address-lists) |
| **YAML anchors and tags, `//` in a condition** | they make a rule read otherwise than it looks; write comments with `#` |
| **Anything of your own site** | hosts, paths, names or tokens only you have |
| **What a rule here or in `policies/` finds already** | a request would count twice |
| **Text you may not give away** | a rule taken from elsewhere needs a source and a licence that allows it |

### What happens then

A person reads every rule, tries it, and may ask you to narrow it. Once
taken it is signed and reaches subscribers within hours. It starts in
shadow on each of their sites, whatever its `mode` says.

Your contribution is published under the [MIT license](LICENSE), with your
name in the history.

## Code and documentation

[Development](docs/development.md) has the commands. A change comes with
its tests, its page in `docs/` and a line under *Unreleased* in
[CHANGELOG.md](CHANGELOG.md).

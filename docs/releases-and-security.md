# Releases and security

Tempeh follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and
[CHANGELOG.md](../CHANGELOG.md) lists what each release changed. Until 1.0.0,
a minor release (0.20 to 0.21) may change a setting or an API, and the
changelog says so under *Changed*.

Each release has a tag, `v0.55.0`. From 0.55.0 on, each has a page under
[Releases](https://github.com/0x3e4/tempeh/releases) on GitHub: *Watch*,
*Custom*, *Releases* tells you of new ones.

To see what you run, look in the dashboard's header, or use `tempeh version`,
`tempeh ctl status` or `GET /v1/status`. `make build` and the images of the
main branch name what is past a release `0.55.0-3-g1a2b3c4`.

## Images

GitHub builds three images from this repository, for amd64 and arm64, and
pushes them once the tests have passed:

| Image | What it is |
| --- | --- |
| `ghcr.io/0x3e4/tempeh` | tempeh, with the dashboard and this documentation |
| `ghcr.io/0x3e4/tempeh-enforcer` | the [kernel enforcer](kernel-blocking.md) |
| `ghcr.io/0x3e4/tempeh-docs` | this documentation as a site of its own |

| Tag | What it is |
| --- | --- |
| `latest` | the newest release |
| `0.55.0`, `0.55` | that release, and the newest of 0.55 |
| `main`, `main-1a2b3c4` | the main branch, and one commit of it: not released yet |

There are images of every release after 0.54.0.

Give `./setup.sh` the name at *Image*, such as `ghcr.io/0x3e4/tempeh:latest`;
the enforcer then comes with the same tag. With a `compose.yml` of your own,
put it at `image:` and take `build:` out. To update:

```sh
docker compose pull && docker compose up -d   # or scripts/rollout.sh: one worker at a time
```

## Reporting a vulnerability

To report a vulnerability, follow [SECURITY.md](../SECURITY.md) and please don't
open a public issue.

---


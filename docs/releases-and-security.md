# Releases and security

Tempeh follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and
[CHANGELOG.md](../CHANGELOG.md) lists what each release changed. Until 1.0.0,
a minor release (0.20 to 0.21) may change a setting or an API, and the
changelog says so under *Changed*. Each release has a tag, `v0.28.0`, and
`make build` names a build by it (`0.28.0-3-g1a2b3c4` past it). To see what you
run, look in the dashboard's header, or use `tempeh version`, `tempeh ctl
status` or `GET /v1/status`.

To report a vulnerability, follow [SECURITY.md](../SECURITY.md) and please don't
open a public issue.

---


# Licenses

Tempeh is under the [MIT License](../LICENSE). What it uses or ships from others
keeps its own license:

- **JA4:** the TLS client fingerprint is from
  [FoxIO](https://github.com/FoxIO-LLC/ja4) (BSD 3-Clause). The other JA4+
  fingerprints (JA4H, JA4S, …) are under the FoxIO License, which restricts
  commercial use, and are not implemented here.
- **SigmaHQ rules:** these are under the Detection Rule License (DRL) 1.1.
  `tempeh sigma sync` keeps the license file next to the downloaded rules.
- **Agentic attack signatures:** the values in
  [`policies/agentic-attacks.yaml`](../policies/agentic-attacks.yaml) are
  from ThreatDefence's
  [agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections)
  (MIT, its notice in the file's header).
- **Inter:** the dashboard's text is set in
  [Inter](https://github.com/rsms/inter) by Rasmus Andersson, under the SIL
  Open Font License 1.1
  ([`internal/api/dashboard/fonts/OFL-Inter.txt`](../internal/api/dashboard/fonts/OFL-Inter.txt)).
- **Martian Mono:** the dashboard's figures, codes and names are set in a font by
  [Evil Martians](https://github.com/evilmartians/mono), under the SIL Open
  Font License 1.1
  ([`internal/api/dashboard/fonts/OFL.txt`](../internal/api/dashboard/fonts/OFL.txt)).
- **Flags:** the dashboard's country flags are from
  [country-flag-icons](https://github.com/catamphetamine/country-flag-icons)
  (MIT, [`internal/api/dashboard/flags/LICENSE.txt`](../internal/api/dashboard/flags/LICENSE.txt)).
- **World map:** the dashboard's dotted world is
  [Natural Earth](https://www.naturalearthdata.com/)'s land (public domain),
  by way of [world-atlas](https://github.com/topojson/world-atlas) 2.0.2.
  [`scripts/landmask.go`](../scripts/landmask.go) reduces it to a mask of
  2-degree cells in
  [`internal/api/dashboard/map.js`](../internal/api/dashboard/map.js).
- **Countries on the map:** Natural Earth's too (v5.1.2), made by
  [`scripts/countrymask.go`](../scripts/countrymask.go) into
  [`internal/api/dashboard/countries.js`](../internal/api/dashboard/countries.js)
  and, finer for zooming in, `world-1.js` and `world-05.js`.
- **libinjection:** SQL and scripts in values are found by
  [libinjection-go](https://github.com/corazawaf/libinjection-go), the Go
  port of Nick Galbreath's libinjection (BSD 3-Clause).
- **GeoIP:** country lookups use
  [maxminddb-golang](https://github.com/oschwald/maxminddb-golang) (ISC). No
  database ships with tempeh; DB-IP's Lite databases require attribution
  (CC BY 4.0).

---


# `wp-rocket-scanner`

Detection-only triage for `WP Rocket` `CVE-2026-125812` — unauthenticated remote code execution, `CVSS 9.8`, exploited in the wild since `25 Nov 2026`. `Patchstack` saw the first attempt at `15:27 UTC` that day, and by `26 Nov` the activity had turned into automated campaigns with tens of thousands of blocked attempts in a single day. `WP Rocket` `3.24.2` (released `19 Nov 2026`) fixes it; `3.24.3` followed on `26 Nov`. Grades your version against the vendor's fix, reads the version from a local install, fingerprints a live site from public reads, and hunts your install and access logs for the footprints `Patchstack` published. Nothing here sends a payload, submits a form, or `POST`s anything.

## `What it checks`

`CVE-2026-125812` is a path traversal (`CWE-22`) in `WP Rocket`'s measurement beacon. `WP Rocket` runs a small script in visitors' browsers that measures each page and reports the results to a public `AJAX` endpoint, `admin-ajax.php` with `action=rocket_beacon`. `WP Rocket` then uses the reported `URL`s to optimise the page, and does not validate them strictly enough. An attacker who sends a crafted report can make the site download content from a server the attacker controls and save it as a `PHP` file. The attacker's code then runs on the server.

Two optimisation features can be abused this way, and the flaw only bites when at least one of them is on:

* LazyLoad for `CSS` background images
* Host Fonts Locally (Self-host `Google Fonts`)

Both are off by default, but both are common on performance-tuned sites. Attackers use both feature paths, sometimes in one request so that whichever feature a site has enabled, one of them fires. They host their payloads on bare `IP` addresses, wildcard `DNS` names such as `nip.io`, temporary `trycloudflare.com` tunnels, and other `WordPress` sites that are likely compromised. Some first check whether a site is vulnerable without revealing their own server. Several independent operators are active; one cluster sent byte-identical requests from four residential `IP` addresses, a sign of a rotating proxy pool.

| `Field` | `Value` |
| --- | --- |
| `CVE` | `CVE-2026-125812` |
| `CVSS` | `9.8` Critical (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, `Patchstack`, the `CNA`) |
| `Affected` | `WP Rocket` `3.15` through `3.24.1`, with either feature above enabled (vendor advisory); `Patchstack`/`CNA` list every version before `3.24.2` |
| `Fixed` | `3.24.2` (released `19 Nov 2026`); `3.24.3` released `26 Nov 2026` |
| `Exploitation` | First attempt `25 Nov 2026 15:27 UTC`; automated campaigns from `26 Nov`, tens of thousands of blocked attempts that day (`Patchstack` telemetry) |
| `CISA KEV` | Not listed as of `28 Nov 2026` |
| `Installs` | `5.5M+` (`Patchstack`) |

## `Usage`

```bash
# grade a version string
python3 wp_rocket_scanner.py --version "3.24.1"
python3 wp_rocket_scanner.py --version "3.24.2"

# both exploitable features confirmed off — a vulnerable version
# grades NOT-EXPOSED instead of VULNERABLE
python3 wp_rocket_scanner.py --version "3.24.1" --features-off

# a local install: version from readme.txt (or wp-rocket.php),
# planted PHP hunt across wp-content
python3 wp_rocket_scanner.py --local-dir /var/www/html

# a live site: homepage fingerprint, public readme.txt, asset ?ver=,
# one plain GET to the beacon endpoint (no data, presence only)
python3 wp_rocket_scanner.py --url https://example.com

# hunt an access log for the campaign's footprints
python3 wp_rocket_scanner.py --version "3.24.1" --access-log /var/log/nginx/access.log

# hunt a WordPress tree for planted PHP without grading a version
python3 wp_rocket_scanner.py --ioc-dir /var/www/html --version "3.24.1"

# a whole fleet at once
python3 wp_rocket_scanner.py --inventory-json fleet.json

# machine output / the advisory summary
python3 wp_rocket_scanner.py --version "3.24.1" --json
python3 wp_rocket_scanner.py --list
```

`--url` `GET`s the homepage, `/wp-content/plugins/wp-rocket/readme.txt` and `/wp-admin/admin-ajax.php?action=rocket_beacon`, and nothing else. `--access-log` greps for `rocket_beacon` calls, traversal markers and payload hosts (`nip.io`, `trycloudflare.com`) in those calls, requests from `Patchstack`'s ten most active attacker `IP`s, and requests for `.php` files under `wp-content/uploads` or `wp-content/wp-rocket-config` (including the `wp-media-*.php` planted-file pattern). `--local-dir` and `--ioc-dir` flag any `.php` under `wp-content/uploads` (where `.php` should never be) and directly in `wp-content/` (only `index.php` belongs there), and list the `.php` files under `wp-content/wp-rocket-config` for review — config files are expected there, so anything modified on or after `2026-11-25`, when exploitation began, or named `wp-media-*.php`, goes first.

Exit codes: `0` patched / no hits, `1` vulnerable or hits found, `2` unknown, `3` usage error.

## `Traps`

* The feature trap. A `3.15`–`3.24.1` install is only exploitable when LazyLoad for `CSS` background images or Host Fonts Locally is enabled. Both are off by default. The scanner cannot see those settings from outside — they live in `wp_options`, not in public `HTML` — so a vulnerable version grades `VULNERABLE` with the condition stated, and `--features-off` is the escape hatch when you have confirmed both are off in `wp-admin`. Turning them off is a mitigation, not a fix: the setting is one click away from danger, so upgrade anyway.
* The below-`3.15` trap. The vendor advisory says the flaw affects `3.15` through `3.24.1`; `Patchstack`/`CNA` list every version before `3.24.2`. The two cannot be resolved from the outside, so below `3.15` grades `UNKNOWN`, never clean. Upgrade regardless.
* The bare-version trap. `WP Rocket` versions are three numbers; `3.24` with no patch number grades `UNKNOWN`, because `3.24.1` is vulnerable and `3.24.2` is fixed and the string does not say which it is.
* The version-hiding trap. `WP Rocket` is a commercial plugin, so its version is not in the `wordpress.org` directory, and many sites block `readme.txt` or strip `?ver=` strings. `--url` reads the version from the public `readme.txt` first and falls back to the lowest `?ver=` on the plugin's own assets in the homepage `HTML`. If neither is exposed, it grades `UNKNOWN` and tells you to check Plugins in `wp-admin` or grade locally.
* The beacon `GET` trap. The `GET` to `admin-ajax.php?action=rocket_beacon` carries no data, so the handler bails immediately — and `WordPress` answers `0` for unknown actions too. It only confirms `admin-ajax.php` is reachable. It never proves the handler is registered and never proves the site is vulnerable. The version grade is the verdict; the beacon note is just presence.
* The patch-is-not-enough trap. Patching closes the hole, it does not undo a break-in. The update stops new attacks but does not remove files an attacker already planted. If you find a planted `.php` file or a `rocket_beacon` hit from one of the ten attacker `IP`s, treat the site as compromised: update, delete the planted files, rotate `WordPress` salts and admin passwords, and review historical logs back to `25 Nov 2026`. A clean log proves nothing on its own — access logs carry no `POST` bodies, so a beacon hit proves the endpoint was called, not what the report contained.
* The `3.24.3` note. `3.24.3` shipped `26 Nov 2026`, after the security fix. Anything at or past `3.24.2` grades `PATCHED`; the scanner does not chase point releases.
* The `CVSS` note. `NVD` had published no record for this `CVE` at the time of writing, so the `9.8` shown here is `Patchstack`'s score as the `CNA`. None of that changes any verdict — the fix table is the same either way.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`34` tests: version parsing (including the bare-version trap), grading on every band (including the below-`3.15` disagreement and the features-off downgrade), mock-server `--url` probes (readme version, asset `?ver=` fallback when `readme.txt` is blocked, no `WP Rocket` present, version not disclosed), synthetic local installs (readme version, `wp-rocket.php` header fallback, planted `PHP` in uploads and `wp-content/`, `wp-media-*.php` in `wp-rocket-config` with a post-`25-Nov` mtime), access-log patterns (including gzipped logs), inventory mode, and `CLI` exit codes.

## `Sources`

* `Patchstack`, "Critical WP Rocket RCE (CVE-2026-125812) Under Active Attack" (`27 Nov 2026`, primary source for the `9.8` score, the exploitation timeline, the ten attacker `IP`s, the payload hosts, and the detection guidance)
* `WP Rocket` (WP Media), "WP Rocket security advisory and mitigation steps for CVE-2026-125812" (primary source for the affected range `3.15`–`3.24.1`, the fix `3.24.2` released `19 Nov 2026`, and the turn-off-both-features mitigation)
* `CVE-2026-125812` record (`25 Nov 2026`, `CWE-22`, affected "from n/a before 3.24.2", `GHSA-hgwq-x88p-q8gj`)
* `Ostorlab`, "WP Rocket Path Traversal RCE, Fixed in 3.24.2 (CVE-2026-125812)" (`28 Nov 2026`, corroborates the timeline, the `3.24.2` release date, and that no public proof of concept was published as of `28 Nov`)
* `Rescana`, "WP Rocket CVE-2026-125812 Unauthenticated RCE Under Active Attack" (`27 Nov 2026`, corroborates the `9.8`, the `3.24.3` release on `26 Nov`, and the `KEV` absence as of `27 Nov`)

Where sources disagree, this scanner follows the vendor advisory and says so. The live disagreement is the affected range: the vendor bounds it at `3.15`–`3.24.1`, while `Patchstack`/`CNA` list every version before `3.24.2` — below `3.15` grades `UNKNOWN` for exactly that reason.

## `Related work`

No public nuclei template was indexed for `CVE-2026-125812` as of `28 Nov 2026`, and no public proof of concept was published as of the same date (`Ostorlab`). `Patchstack` ships a `RapidMitigate` rule for its own customers and published `Sigma`/hunting queries in third-party write-ups; this scanner is the open, standalone counterpart: version grading against the vendor fix with the `3.15` lower bound and the feature condition stated plainly, exposure fingerprinting of a live site from public reads, and the local planted-file and access-log hunts from `Patchstack`'s own detection guidance — all without sending exploit traffic. No `foxcornlab` scanner covered `WP Rocket` before this one.

## `Thanks to`

* `Vorelito` — for reporting the flaw to `Patchstack` on `4 Nov 2026`
* `Patchstack` — for the `CNA` record, the exploitation telemetry, the attacker `IP`s, and detection guidance published while the campaign was still running
* `WP Rocket` (WP Media) — for shipping the fix on `19 Nov`, six days before the first observed exploitation, and for a vendor advisory that names the affected range and the mitigation plainly

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `WP Rocket`, update to `3.24.2` or later — then hunt, because the actor was probing before the patch existed and the update does not remove what they planted.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.

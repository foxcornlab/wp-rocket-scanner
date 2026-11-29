#!/usr/bin/env python3
"""Detection-only triage for WP Rocket CVE-2026-125812.

On 19 November 2026 WP Rocket (WP Media) shipped 3.24.2, a security
release that tightens validation of cached CSS, font and preconnect
files. On 25 November 2026 Patchstack, the CVE Numbering Authority
for the flaw, published CVE-2026-125812 and saw the first exploitation
attempt at 15:27:11 UTC the same day; by 26 November the activity had
turned into automated campaigns, with tens of thousands of blocked
attempts on that day alone. Patchstack published its active-attack
analysis on 27 November 2026. The CVE is not in CISA's Known
Exploited Vulnerabilities catalog as of 28 November 2026, and no
public nuclei template was indexed for it as of the same date.

The flaw is a path traversal (CWE-22) in WP Rocket's measurement
beacon. WP Rocket runs a small script in visitors' browsers that
measures each page and reports the results to a public AJAX endpoint,
`admin-ajax.php` with `action=rocket_beacon`. WP Rocket then uses the
reported URLs to optimise the page, and does not validate them
strictly enough. An attacker who sends a crafted report can make the
site download content from a server the attacker controls and save it
as a PHP file. The attacker's code then runs on the server.

Two optimisation features can be abused this way: LazyLoad for CSS
background images and local hosting of Google Fonts (called Host
Fonts Locally in WP Rocket's settings). Both are off by default, but
both are common on performance-tuned sites. Attackers use both
feature paths, sometimes in one request so that whichever feature a
site has enabled, one of them fires. They host their payloads on bare
IP addresses, wildcard DNS names such as `nip.io`, temporary
`trycloudflare.com` tunnels, and other WordPress sites that are
likely compromised.

Patchstack scores it CVSS 3.1 9.8, vector
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, unauthenticated remote
code execution, affecting WP Rocket versions before 3.24.2. The vendor
advisory narrows the affected range to 3.15 through 3.24.1. This
scanner follows the vendor's band and says so where the two disagree.

Detection only. This scanner never sends a payload, never submits a
form, and never POSTs anything. It grades a version string against
the vendor's fixed release, reads the version from a local WordPress
install, fingerprints a live site from public reads (homepage HTML,
the plugin's public `readme.txt`, version query strings on its own
assets, and one plain GET to the beacon endpoint that carries no data),
and hunts a local install and access logs for the footprints
Patchstack published: `rocket_beacon` POSTs, the ten most active
attacker IP addresses, `nip.io` and `trycloudflare.com` payload
hosts, and planted PHP files in `wp-content/uploads/`,
`wp-content/wp-rocket-config/` and `wp-content/` itself. No public
scanner was indexed for this CVE when this tool was written, and no
public tool grades the version band with the vendor's 3.15 lower
bound or hunts the local footprints. That is the gap this scanner
fills.
"""

import argparse
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory table
# ---------------------------------------------------------------------------

CVE = "CVE-2026-125812"
CVSS = "9.8"
CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
FIXED = (3, 24, 2)
# Vendor advisory (wp-rocket.me): affected 3.15 through 3.24.1. The
# vulnerable features arrived with 3.15, so below that the vendor's
# range does not apply — but Patchstack/CNA list every version before
# 3.24.2, so below 3.15 grades UNKNOWN, not clean.
AFFECTED_MIN = (3, 15, 0)
FIRST_EXPLOITATION = "2026-11-25"
# Ten most active attacker addresses, Patchstack 27 Nov 2026, roughly
# half of all blocked attempts since 25 Nov 2026.
ATTACKER_IPS = [
    "103.235.74.71",   # Ikubaru (Indonesia), 5,352 blocked
    "157.245.122.230",  # DigitalOcean, 5,003 blocked
    "152.89.170.194",  # C1V Hosting (Italy), 3,455 blocked
    "180.232.236.101",  # Eastern Telecom (Philippines), 2,288 blocked
    "103.235.74.72",   # Ikubaru (Indonesia), 1,950 blocked
    "201.79.120.217",  # DigitalOcean, 1,938 blocked
    "112.78.154.32",   # Biznet (Indonesia), 1,876 blocked
    "167.71.75.155",   # DigitalOcean, 1,600 blocked
    "43.163.8.253",    # Aceville / Tencent Cloud (Singapore), 1,326 blocked
    "51.79.199.209",   # OVH (Singapore), 1,018 blocked
]
# Payload hosts Patchstack observed: bare IPs, nip.io wildcard DNS,
# trycloudflare.com tunnels, compromised WordPress sites.
PAYLOAD_HOST_MARKERS = ["nip.io", "trycloudflare.com"]

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
STABLE_TAG_RE = re.compile(r"Stable tag:\s*(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
PLUGIN_HEADER_RE = re.compile(r"^\s*\*?\s*Version:\s*(\d+\.\d+(?:\.\d+)?)",
                              re.IGNORECASE | re.MULTILINE)
ASSET_VER_RE = re.compile(
    r"wp-content/plugins/wp-rocket/[^\"'\s<>]*[?&]ver=(\d+\.\d+(?:\.\d+)?)")
# A file planted by this campaign. Patchstack names wp-media-*.php
# as an example; any .php where no .php should ever be is a hit.
PLANTED_NAME_RE = re.compile(r"wp-media-.*\.php$", re.IGNORECASE)


def parse_version(raw):
    """Parse a WP Rocket version string.

    Returns (tuple, bare) where tuple is (major, minor, patch) or None
    and bare is True when the string carried no patch number at all
    ("3.24" with no third component). A bare version cannot be graded:
    3.24.1 is vulnerable and 3.24.2 is fixed, and the string does not
    say which it is.
    """
    if raw is None:
        return None, False
    text = str(raw).strip()
    match = VERSION_RE.search(text)
    if not match:
        return None, False
    major, minor = int(match.group(1)), int(match.group(2))
    if match.group(3) is None:
        return None, True
    return (major, minor, int(match.group(3))), False


def fmt_version(version):
    if version is None:
        return "unknown"
    return "%d.%d.%d" % version


def grade_version(version, features_off=False):
    """Grade one version against the vendor's fix table.

    Returns (verdict, detail). Verdicts: PATCHED, VULNERABLE,
    NOT-EXPOSED, UNKNOWN. A VULNERABLE version is only exploitable
    when LazyLoad for CSS background images or Host Fonts Locally is
    enabled; pass features_off=True when both are confirmed off and
    the verdict drops to NOT-EXPOSED. Below 3.15 grades UNKNOWN: the
    vendor says the flaw starts at 3.15, Patchstack/CNA list every
    version before 3.24.2, and the two cannot be resolved from the
    outside — upgrade anyway.
    """
    if version is None:
        return "UNKNOWN", "no version to grade"
    if version >= FIXED:
        return ("PATCHED",
                "WP Rocket %s is at or past the fixed release %s"
                % (fmt_version(version), fmt_version(FIXED)))
    if version < AFFECTED_MIN:
        return ("UNKNOWN",
                "WP Rocket %s is below %s: the vendor advisory says the "
                "flaw affects 3.15 through 3.24.1, while Patchstack/CNA "
                "list every version before 3.24.2 — cannot resolve from "
                "the outside, upgrade to %s or later regardless"
                % (fmt_version(version), fmt_version(AFFECTED_MIN),
                   fmt_version(FIXED)))
    if features_off:
        return ("NOT-EXPOSED",
                "WP Rocket %s is in the vulnerable range, but both "
                "exploitable features (LazyLoad for CSS background images "
                "and Host Fonts Locally) are confirmed off, so the "
                "documented attack path does not apply — upgrade to %s "
                "anyway, the setting is one click away from danger"
                % (fmt_version(version), fmt_version(FIXED)))
    return ("VULNERABLE",
            "WP Rocket %s is in the affected range %s through %s and the "
            "fix is %s — exploitable when LazyLoad for CSS background "
            "images or Host Fonts Locally is enabled; check WP Rocket "
            "settings, both are off by default but common on "
            "performance-tuned sites"
            % (fmt_version(version), fmt_version(AFFECTED_MIN),
               fmt_version((3, 24, 1)), fmt_version(FIXED)))


# ---------------------------------------------------------------------------
# Live probing: plain GETs only, no POSTs, no payloads
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET with a short timeout. Returns (status, headers, body)."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "wp-rocket-scanner/1.0 (detection-only)")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(262144)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(262144)
        except Exception:
            body = b""
        return exc.code, exc.headers, body
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode()


def _version_from_readme(body):
    """Pull the Stable tag out of a plugin readme.txt body."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    match = STABLE_TAG_RE.search(text)
    if not match:
        return None
    version, _bare = parse_version(match.group(1))
    return version


def probe_url(base, features_off=False):
    """Probe a live WordPress site with read-only GETs.

    Fetches the homepage, the plugin's public readme.txt and one
    plain GET to the beacon endpoint (no data, no POST). Returns
    (verdict, detail, version, notes). A live probe can confirm WP
    Rocket is present and read its version when the site exposes it,
    but it cannot see whether the two exploitable features are
    enabled — those live in wp_options, not in public HTML — so a
    vulnerable version grades VULNERABLE with the condition stated.
    """
    base = base.rstrip("/")
    notes = []
    version = None
    version_source = None

    status, _headers, body = _http_get(base + "/")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if status is None:
        return ("UNKNOWN", "homepage at %s did not answer (%s)"
                % (base, text.strip()[:120]), None, notes)
    if status != 200:
        return ("UNKNOWN", "homepage at %s answered HTTP %s"
                % (base, status), None, notes)
    fingerprints = []
    if "wp-content/plugins/wp-rocket/" in text:
        fingerprints.append("wp-rocket asset paths in the homepage HTML")
    if "This website is like a Rocket" in text:
        fingerprints.append("WP Rocket HTML comment in the homepage")
    if "rocket_lazyload" in text or "data-rocket" in text:
        fingerprints.append("rocket lazyload markers in the homepage HTML")
    if not fingerprints:
        return ("NOT-EXPOSED",
                "no WP Rocket fingerprint in the homepage HTML at %s"
                % base, None,
                ["the homepage carries no wp-rocket asset paths, no WP "
                 "Rocket comment and no rocket lazyload markers"])
    notes.append("WP Rocket present: %s" % "; ".join(fingerprints))

    # Version from the plugin's public readme.txt — the authoritative
    # source when the site serves it.
    readme_url = base + "/wp-content/plugins/wp-rocket/readme.txt"
    status, _headers, body = _http_get(readme_url)
    if status == 200:
        version = _version_from_readme(body)
        if version is not None:
            version_source = "readme.txt Stable tag at %s" % readme_url
        else:
            notes.append("readme.txt at %s answers but carries no Stable tag"
                         % readme_url)
    else:
        notes.append("readme.txt at %s answered HTTP %s (some sites block it)"
                     % (readme_url, status))

    # Fallback: ?ver= query strings on WP Rocket's own assets in the
    # homepage HTML. Take the lowest reported version — the
    # conservative read when assets disagree.
    asset_versions = []
    for match in ASSET_VER_RE.finditer(text):
        parsed, _bare = parse_version(match.group(1))
        if parsed is not None:
            asset_versions.append(parsed)
    if version is None and asset_versions:
        version = min(asset_versions)
        version_source = "lowest ?ver= on WP Rocket assets in the homepage HTML"
        if len(set(asset_versions)) > 1:
            notes.append("WP Rocket assets disagree on version (%s); using "
                         "the lowest, %s"
                         % (", ".join(fmt_version(v) for v in sorted(set(asset_versions))),
                            fmt_version(version)))
    if version is not None:
        notes.append("version %s read from %s"
                     % (fmt_version(version), version_source))

    # Beacon endpoint presence. A plain GET carries no data, so the
    # handler bails immediately; WordPress answers "0" for unknown
    # actions too, so this only confirms admin-ajax.php is reachable,
    # never that the handler is registered or the site is vulnerable.
    beacon_url = base + "/wp-admin/admin-ajax.php?action=rocket_beacon"
    status, _headers, body = _http_get(beacon_url)
    beacon_text = body.decode("utf-8", "replace").strip()[:40] if isinstance(body, bytes) else str(body).strip()[:40]
    if status == 200:
        notes.append("beacon endpoint %s answers HTTP 200 (body %r) — "
                     "presence only: a GET carries no data, and WordPress "
                     "answers 0 for unknown actions too"
                     % (beacon_url, beacon_text))
    elif status is not None:
        notes.append("beacon endpoint %s answered HTTP %s"
                     % (beacon_url, status))
    else:
        notes.append("beacon endpoint %s did not answer (%s)"
                     % (beacon_url, beacon_text))

    if version is None:
        return ("UNKNOWN",
                "WP Rocket is present but the version is not disclosed in "
                "public reads — check Plugins in wp-admin, or grade the "
                "version locally with --version or --local-dir",
                None, notes)
    verdict, detail = grade_version(version, features_off)
    return verdict, detail, version, notes


# ---------------------------------------------------------------------------
# Local inspection: install dir and planted files
# ---------------------------------------------------------------------------

def _iter_files(root, max_files=20000):
    """Walk a tree, skipping VCS and package-manager bulk. Yields Paths."""
    root = Path(root)
    if not root.exists():
        return
    count = 0
    skip = {".git", ".svn", "node_modules", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            count += 1
            if count > max_files:
                return
            yield Path(dirpath) / name


def find_plugin_version(root):
    """Read the WP Rocket version from a local WordPress tree.

    Tries readme.txt's Stable tag first, then the Version header in
    wp-rocket.php. Returns (version_or_None, notes).
    """
    root = Path(root)
    candidates = []
    for path in _iter_files(root):
        if path.name == "readme.txt" and path.parent.name == "wp-rocket":
            candidates.append(path)
    candidates.sort(key=lambda p: str(p))
    for readme in candidates:
        try:
            version = _version_from_readme(readme.read_bytes())
        except OSError:
            continue
        if version is not None:
            return version, ["version %s read from %s"
                             % (fmt_version(version), readme)]
    for path in _iter_files(root):
        if path.name == "wp-rocket.php":
            try:
                header = path.read_text(errors="replace")
            except OSError:
                continue
            match = PLUGIN_HEADER_RE.search(header)
            if match:
                version, _bare = parse_version(match.group(1))
                if version is not None:
                    return version, ["version %s read from %s"
                                     % (fmt_version(version), path)]
    return None, ["no wp-content/plugins/wp-rocket/readme.txt or "
                  "wp-rocket.php with a parseable version found under %s"
                  % root]


def find_wp_content(root):
    """Locate the wp-content directory under root, or None."""
    root = Path(root)
    if root.name == "wp-content" and root.is_dir():
        return root
    direct = root / "wp-content"
    if direct.is_dir():
        return direct
    for dirpath, dirnames, _filenames in os.walk(root):
        if "wp-content" in dirnames:
            return Path(dirpath) / "wp-content"
    return None


def hunt_planted_php(wp_content):
    """Hunt a wp-content tree for PHP files the attacker plants.

    Patchstack's detection guidance: unexpected PHP files in
    `wp-content/wp-rocket-config/`, `wp-content/uploads/` or directly
    in `wp-content/`, for example `wp-media-*.php`. Uploads should
    never contain .php at all, and wp-content/ itself should hold
    only index.php, so those grade SUSPICIOUS. wp-rocket-config
    legitimately holds per-site config .php files, so those are
    listed for REVIEW with their modification time — anything
    modified on or after 2026-11-25, when exploitation began, goes
    first. Returns (findings, notes).
    """
    wp_content = Path(wp_content)
    findings = []
    notes = []
    cutoff = datetime(2026, 11, 25, tzinfo=timezone.utc)

    uploads = wp_content / "uploads"
    if uploads.is_dir():
        count = 0
        for path in sorted(uploads.rglob("*.php")):
            if not path.is_file():
                continue
            count += 1
            findings.append({"kind": "PLANTED-PHP",
                             "file": str(path),
                             "reason": ".php file under wp-content/uploads, "
                                       "where .php should never be"})
        notes.append("checked %d .php file%s under wp-content/uploads"
                     % (count, "s" if count != 1 else ""))
    else:
        notes.append("no wp-content/uploads directory under %s" % wp_content)

    for path in sorted(wp_content.glob("*.php")):
        if path.name == "index.php":
            continue
        findings.append({"kind": "PLANTED-PHP",
                         "file": str(path),
                         "reason": ".php file directly in wp-content (only "
                                   "index.php belongs there)"})

    config_dir = wp_content / "wp-rocket-config"
    if config_dir.is_dir():
        review = []
        for path in sorted(config_dir.glob("*.php")):
            if not path.is_file():
                continue
            try:
                mtime = datetime.fromtimestamp(path.stat().st_mtime,
                                               tz=timezone.utc)
            except OSError:
                mtime = None
            reasons = ["config .php — expected in wp-rocket-config, review it"]
            if PLANTED_NAME_RE.search(path.name):
                reasons.append("name matches the wp-media-*.php pattern "
                               "Patchstack names for planted files")
            if mtime is not None and mtime >= cutoff:
                reasons.append("modified %s, on or after exploitation began "
                               "(2026-11-25)" % mtime.date().isoformat())
            review.append({"kind": "REVIEW-CONFIG-PHP",
                           "file": str(path),
                           "reason": "; ".join(reasons)})
        findings.extend(review)
        notes.append("listed %d .php file%s under wp-content/wp-rocket-config "
                     "for review" % (len(review), "s" if len(review) != 1 else ""))
    else:
        notes.append("no wp-content/wp-rocket-config directory under %s"
                     % wp_content)
    return findings, notes


def read_local_dir(path, features_off=False):
    """Inspect a local WordPress install.

    Returns (version, findings, notes). The path may be the WordPress
    root, the wp-content directory, or the plugin directory itself.
    """
    root = Path(path)
    notes = []
    if not root.exists():
        return None, [], ["local path %s does not exist" % path]
    version, version_notes = find_plugin_version(root)
    notes.extend(version_notes)
    wp_content = find_wp_content(root)
    if wp_content is None:
        notes.append("no wp-content directory found under %s" % path)
        return version, [], notes
    findings, hunt_notes = hunt_planted_php(wp_content)
    notes.extend(hunt_notes)
    return version, findings, notes


# ---------------------------------------------------------------------------
# Access-log hunting
# ---------------------------------------------------------------------------

LOG_PATTERNS = [
    (re.compile(r"admin-ajax\.php[^\"\s]*action=rocket_beacon", re.IGNORECASE),
     "rocket_beacon POST — the exploited endpoint (all attempts go here)"),
    (re.compile(r"rocket_beacon[^\"\s]*(%2e%2e|\.\.|nip\.io|trycloudflare\.com|https?%3A)",
                re.IGNORECASE),
     "rocket_beacon request carrying traversal markers or a payload host"),
    (re.compile(r"|".join(re.escape(ip) for ip in ATTACKER_IPS)),
     "request from one of Patchstack's ten most active attacker IPs"),
    (re.compile(r"(nip\.io|trycloudflare\.com)", re.IGNORECASE),
     "payload-host marker (nip.io wildcard DNS or trycloudflare.com tunnel)"),
    (re.compile(r"wp-content/(uploads|wp-rocket-config)/[^\"\s]*\.php", re.IGNORECASE),
     "request for a .php file under wp-content/uploads or wp-rocket-config"),
    (re.compile(r"wp-content/wp-media-[^\"\s]*\.php", re.IGNORECASE),
     "request for a wp-media-*.php planted file"),
]


def _open_log(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def scan_access_log(path):
    """Grep an access log for the campaign's footprints.

    Returns (hits, notes). A hit is the matching line, trimmed, with
    the pattern that matched. Long lines are truncated so one beacon
    report does not flood the output. Access logs carry no POST
    bodies, so a beacon hit proves the endpoint was called, not what
    the report contained — pair it with the planted-file hunt.
    """
    target = Path(path)
    if not target.exists():
        return [], ["access log %s does not exist" % path]
    hits = []
    lines = 0
    try:
        handle = _open_log(target)
    except OSError as exc:
        return [], ["cannot open access log %s (%s)" % (path, exc)]
    with handle:
        for line in handle:
            lines += 1
            stripped = line.strip()
            if not stripped:
                continue
            for pattern, label in LOG_PATTERNS:
                if pattern.search(stripped):
                    hits.append({"line": stripped[:500], "pattern": label})
                    break
            if len(hits) >= 100:
                break
    notes = ["scanned %d lines of %s, %d matching line%s"
             % (lines, path, len(hits), "s" if len(hits) != 1 else "")]
    if len(hits) >= 100:
        notes.append("hit cap reached (100), refine the search")
    return hits, notes


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def grade_one(entry, features_off=False):
    """Grade one inventory entry.

    Entry keys: "version" (string), "url" (WordPress site root URL),
    "local_dir" (WordPress install path). Optional: "access_log"
    path, "ioc_dir" path, "features_off" bool. Returns a result dict.
    """
    result = {"host": entry.get("host") or entry.get("url") or
              entry.get("local_dir") or entry.get("version") or "?"}
    entry_features_off = bool(entry.get("features_off", features_off))
    version = None
    notes = []
    findings = []
    if "version" in entry:
        version, bare = parse_version(entry["version"])
        if version is None:
            notes.append("version %r is not parseable%s"
                         % (entry["version"],
                            " (bare version, patch level unknown)" if bare else ""))
            result["verdict"] = "UNKNOWN"
            result["detail"] = "version %r is not parseable" % entry["version"]
        else:
            verdict, detail = grade_version(version, entry_features_off)
            result["verdict"] = verdict
            result["detail"] = detail
    elif "url" in entry:
        verdict, detail, found, url_notes = probe_url(entry["url"],
                                                      entry_features_off)
        result["verdict"] = verdict
        result["detail"] = detail
        notes.extend(url_notes)
        version = found
    elif "local_dir" in entry:
        version, local_findings, local_notes = read_local_dir(
            entry["local_dir"], entry_features_off)
        findings.extend(local_findings)
        notes.extend(local_notes)
        if version is None:
            result["verdict"] = "UNKNOWN"
            result["detail"] = ("no WP Rocket version found under %s"
                                % entry["local_dir"])
        else:
            verdict, detail = grade_version(version, entry_features_off)
            result["verdict"] = verdict
            result["detail"] = detail
    else:
        return dict(result, verdict="UNKNOWN",
                    detail="entry has no version, url or local_dir",
                    notes=notes)
    if version is not None:
        result["version"] = fmt_version(version)
    result["notes"] = notes
    log_path = entry.get("access_log")
    if log_path:
        hits, log_notes = scan_access_log(log_path)
        notes.extend(log_notes)
        if hits:
            findings.extend({"kind": "ACCESS-LOG-HIT", **hit} for hit in hits)
            if result.get("verdict") == "PATCHED":
                result["verdict"] = "VULNERABLE"
                notes.append("access log shows exploitation footprints even "
                             "though the version is patched — patching does "
                             "not undo a break-in")
    ioc_dir = entry.get("ioc_dir")
    if ioc_dir:
        wp_content = find_wp_content(ioc_dir)
        if wp_content is None:
            notes.append("no wp-content directory found under %s" % ioc_dir)
        else:
            ioc_findings, ioc_notes = hunt_planted_php(wp_content)
            findings.extend(ioc_findings)
            notes.extend(ioc_notes)
    if findings:
        result["findings"] = findings
        if result.get("verdict") == "PATCHED":
            result["verdict"] = "VULNERABLE"
            notes.append("local footprints found even though the version is "
                         "patched — hunt, because the actor was in before "
                         "the patch existed")
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Detection-only triage for WP Rocket %s "
                    "(unauthenticated RCE, CVSS %s, exploited in the wild "
                    "since 25 Nov 2026). Never sends payloads or POSTs."
                    % (CVE, CVSS))
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--version", metavar="VERSION",
                       help="grade a version string, e.g. 3.24.1")
    group.add_argument("--version-file", metavar="FILE",
                       help="read the version from a file (a version string, "
                            "or a readme.txt / wp-rocket.php file)")
    group.add_argument("--url", metavar="URL",
                       help="WordPress site root URL, e.g. "
                            "https://example.com (plain GETs only; the "
                            "version comes from public reads)")
    group.add_argument("--local-dir", metavar="DIR",
                       help="local WordPress install, wp-content dir or "
                            "plugin dir")
    group.add_argument("--inventory-json", metavar="FILE",
                       help="grade a fleet from a JSON list of entries")
    group.add_argument("--list", action="store_true",
                       help="print the advisory summary and exit")
    parser.add_argument("--features-off", action="store_true",
                        help="both exploitable features (LazyLoad for CSS "
                             "background images and Host Fonts Locally) are "
                             "confirmed off — a vulnerable version grades "
                             "NOT-EXPOSED instead of VULNERABLE")
    parser.add_argument("--access-log", metavar="PATH",
                        help="hunt an access log for the campaign's footprints")
    parser.add_argument("--ioc-dir", metavar="PATH",
                        help="hunt a WordPress tree for planted PHP files "
                             "without grading a version")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    return parser


def _print_human(result):
    print("host: %s" % result.get("host", "?"))
    if "version" in result:
        print("version: %s" % result["version"])
    print("verdict: %s" % result["verdict"])
    if "detail" in result:
        print("detail: %s" % result["detail"])
    for note in result.get("notes", []):
        print("note: %s" % note)
    for finding in result.get("findings", []):
        print("finding [%s]: %s — %s"
              % (finding.get("kind", "?"), finding.get("file", finding.get("line", "?")),
                 finding.get("reason", finding.get("pattern", ""))))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        print("WP Rocket %s — unauthenticated RCE, CVSS %s (%s)"
              % (CVE, CVSS, CVSS_VECTOR))
        print("Affected: WP Rocket 3.15 through 3.24.1 (vendor advisory), "
              "with LazyLoad for CSS background images or Host Fonts Locally "
              "enabled; Patchstack/CNA list every version before 3.24.2")
        print("Fixed: 3.24.2 (released 19 Nov 2026); 3.24.3 released 26 Nov 2026")
        print("Exploitation: first attempt 25 Nov 2026 15:27 UTC (Patchstack); "
              "automated campaigns from 26 Nov 2026, tens of thousands of "
              "blocked attempts that day")
        print("Endpoint: POST /wp-admin/admin-ajax.php action=rocket_beacon")
        print("Payload hosts: bare IPs, nip.io, trycloudflare.com tunnels, "
              "compromised WordPress sites")
        print("Ten most active attacker IPs (Patchstack, 27 Nov 2026):")
        for ip in ATTACKER_IPS:
            print("  %s" % ip)
        print("CISA KEV: not listed as of 28 Nov 2026")
        return 0

    results = []
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print("cannot read inventory %s (%s)" % (args.inventory_json, exc),
                  file=sys.stderr)
            return 3
        if not isinstance(entries, list):
            print("inventory %s is not a JSON list" % args.inventory_json,
                  file=sys.stderr)
            return 3
        for entry in entries:
            results.append(grade_one(entry, args.features_off))
    else:
        entry = {}
        if args.version:
            entry["version"] = args.version
        elif args.version_file:
            try:
                text = Path(args.version_file).read_text()
            except OSError as exc:
                print("cannot read version file %s (%s)" % (args.version_file, exc),
                      file=sys.stderr)
                return 3
            version = _version_from_readme(text)
            if version is not None:
                entry["version"] = fmt_version(version)
            else:
                match = PLUGIN_HEADER_RE.search(text)
                if match:
                    entry["version"] = match.group(1)
                else:
                    entry["version"] = text.strip()
        elif args.url:
            entry["url"] = args.url
        elif args.local_dir:
            entry["local_dir"] = args.local_dir
        else:
            parser.print_usage(sys.stderr)
            print("give one of --version, --version-file, --url, --local-dir, "
                  "--inventory-json or --list", file=sys.stderr)
            return 3
        if args.access_log:
            entry["access_log"] = args.access_log
        if args.ioc_dir:
            entry["ioc_dir"] = args.ioc_dir
        results.append(grade_one(entry, args.features_off))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            _print_human(result)
            print()

    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

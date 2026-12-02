#!/usr/bin/env python3
"""7-J provenance & license measurement (2026-11-29) — pair of the 7-I inventory.

Purpose (recorded in docs/security/notes/2026-11-29_7j_provenance_license_research.md):
  the decision-maker's directive "اعمل بحث وخطة للتطوير" asked for real research
  and a development plan. This script measures everything measurable WITHOUT
  touching any gated content (the 7-I red line stays: no bypass, no mirroring):

  * the GitHub profile + per-repository LICENSE state of the owner of the
    gated dataset Vyber07/cyber-security (identity provenance),
  * the official ARVO artifacts (n132/ARVO, n132/ARVO-Meta) license state,
  * the official public HF ARVO dataset metadata (gated flag + license tag),
  * the gated Vyber07/cyber-security card metadata + its public LICENSE file,
  * the CISA KEV data repository (cisagov/kev-data) license state.

Endpoints used (all public):
  GET https://api.github.com/users/vyber07
  GET https://api.github.com/users/vyber07/repos?per_page=100&sort=updated
  GET https://api.github.com/repos/n132/ARVO
  GET https://api.github.com/repos/n132/ARVO-Meta
  GET https://api.github.com/repos/cisagov/kev-data
  GET https://huggingface.co/api/datasets/n132n132/ARVO
  GET https://huggingface.co/api/datasets/Vyber07/cyber-security
  GET https://huggingface.co/datasets/Vyber07/cyber-security/resolve/main/LICENSE

GH_TOKEN (optional, env only) is sent as a Bearer header to GitHub's API solely
to lift anonymous rate limits; it is never printed, stored, or written to the
output. No Hugging Face token is used or needed: everything fetched here is
public even on the gated dataset (tree/card/LICENSE) — measured in 7-I.

Output: full JSON at $MIZAN_7J_OUT (default: <system tempdir>/7j_provenance_license.json)
plus a printed license-field summary. The script measures; the note adjudicates.
"""

import json
import os
import tempfile
from datetime import datetime, timezone

from _safe_http import open_https

UA = "mizan-7j-provenance/1.0"
OUT_PATH = os.environ.get(
    "MIZAN_7J_OUT",
    os.path.join(tempfile.gettempdir(), "7j_provenance_license.json"),
)

ARVO_REPOS = ["n132/ARVO", "n132/ARVO-Meta"]
KEV_REPO = "cisagov/kev-data"
OWNER = "vyber07"
HF_GATED = "Vyber07/cyber-security"
HF_ARVO = "n132n132/ARVO"


def _open(url):
    headers = {"User-Agent": UA}
    if url.startswith("https://api.github.com/"):
        gh_token = os.environ.get("GH_TOKEN")
        if gh_token:
            headers["Authorization"] = "Bearer " + gh_token
    if url.startswith("https://api.github.com/"):
        allowed_hosts = {"api.github.com"}
    elif url.startswith("https://huggingface.co/"):
        allowed_hosts = {"huggingface.co"}
    else:
        raise ValueError("provenance endpoint is not an approved HTTPS URL")
    return open_https(
        url, allowed_hosts=allowed_hosts, headers=headers, timeout=90,
    )


def get_json(url):
    """Fetch a URL and parse the response body as JSON."""
    with _open(url) as r:
        return json.loads(r.read().decode("utf-8"))


def get_status_body(url):
    """Fetch a URL and return (http_status, decoded_body) verbatim."""
    with _open(url) as r:
        return r.status, r.read().decode("utf-8", errors="replace")


def measure_owner_profile():
    """Measure the dataset owner's GitHub profile via the public API."""
    d = get_json(f"https://api.github.com/users/{OWNER}")
    return {
        "login": d.get("login"),
        "name": d.get("name"),
        "type": d.get("type"),
        "public_repos": d.get("public_repos"),
        "followers": d.get("followers"),
        "following": d.get("following"),
        "created_at": d.get("created_at"),
        "updated_at": d.get("updated_at"),
        "location": d.get("location"),
        "bio": d.get("bio"),
    }


def measure_owner_repos():
    """Measure every public repository of the owner with its license state."""
    repos = get_json(f"https://api.github.com/users/{OWNER}/repos?per_page=100&sort=updated")
    out = []
    for r in repos:
        lic = r.get("license") or {}
        out.append(
            {
                "name": r.get("name"),
                "language": r.get("language"),
                "fork": r.get("fork"),
                "stars": r.get("stargazers_count"),
                "license_spdx": lic.get("spdx_id"),
                "license_name": lic.get("name"),
                "pushed_at": r.get("pushed_at"),
            }
        )
    return sorted(out, key=lambda x: x["name"] or "")


def measure_repo(repo_full_name):
    """Measure one GitHub repository's license state and activity."""
    d = get_json(f"https://api.github.com/repos/{repo_full_name}")
    lic = d.get("license") or {}
    return {
        "full_name": d.get("full_name"),
        "license_spdx": lic.get("spdx_id"),
        "license_name": lic.get("name"),
        "stars": d.get("stargazers_count"),
        "open_issues": d.get("open_issues_count"),
        "pushed_at": d.get("pushed_at"),
    }


def measure_hf_dataset(dataset_id):
    """Measure one Hugging Face dataset's public metadata (gate + license tags)."""
    d = get_json(f"https://huggingface.co/api/datasets/{dataset_id}")
    return {
        "id": d.get("id"),
        "gated": d.get("gated"),
        "private": d.get("private"),
        "license_tags": [t for t in (d.get("tags") or []) if t.startswith("license:")],
        "downloads": d.get("downloads"),
        "likes": d.get("likes"),
        "lastModified": d.get("lastModified"),
    }


def measure_vyber_license_file():
    """Fetch the gated dataset's public LICENSE file and probe its text markers."""
    status, body = get_status_body(
        f"https://huggingface.co/datasets/{HF_GATED}/resolve/main/LICENSE"
    )
    return {
        "http_status": status,
        "bytes": len(body.encode("utf-8")),
        "mentions_commercial_prohibition": "Commercial use is strictly prohibited" in body,
        "mentions_fair_use": "fair use" in body.lower(),
        "mentions_apache": "Apache" in body,
        "first_400_chars": body[:400],
    }


def main():
    """Run the full 7-J measurement and write the JSON evidence file."""
    out = {
        "measured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "owner_profile": measure_owner_profile(),
        "owner_repos": measure_owner_repos(),
        "arvo_official_repos": {name: measure_repo(name) for name in ARVO_REPOS},
        "kev_data_repo": measure_repo(KEV_REPO),
        "hf_arvo_official": measure_hf_dataset(HF_ARVO),
        "hf_gated_card": measure_hf_dataset(HF_GATED),
        "gated_license_file": measure_vyber_license_file(),
    }
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    print(f"full JSON written to {OUT_PATH}")


if __name__ == "__main__":
    main()

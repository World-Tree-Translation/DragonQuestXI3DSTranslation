"""Puts the CIA patch of the latest release next to the web patcher, for the site's GitHub Action
(.github/workflows/pages.yml). The page then downloads it itself (same site: no CORS problem) and
the player only gives their CIA.

  python latest_patch.py [--repo OWNER/NAME] [--api URL] [--site DIR]

Latest release = GitHub's "latest": the newest one that is neither a draft nor a pre-release (mark
test builds as pre-releases). It must carry exactly one .dqxipatch; a "<name>.sha256" next to it is
checked. Writes <site>/patcher/patches/<name> and latest.json {file, sha256, version, size,
release, release_url}. No release, or no .dqxipatch in it: nothing is written and the site goes out
without an automatic patch (the page asks for the file). Anything inconsistent stops the job.

Source: dqxi-cia-patcher/site/ (tested there); copied into the site repository's .github/."""
import argparse
import hashlib
import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile


def _get(url, token=None, accept="application/vnd.github+json"):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "site-latest-patch"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    ap.add_argument("--api", default=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    ap.add_argument("--site", default=".")
    a = ap.parse_args(argv)
    if not a.repo:
        sys.exit("--repo (or GITHUB_REPOSITORY) required")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        rel = json.loads(_get(f"{a.api}/repos/{a.repo}/releases/latest", token))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print("no published release: site without an automatic patch")
            return 0
        raise
    assets = {x["name"]: x for x in rel.get("assets", [])}
    patches = sorted(n for n in assets if n.endswith(".dqxipatch"))
    if not patches:
        print(f"release {rel.get('tag_name')}: no .dqxipatch, site without an automatic patch")
        return 0
    if len(patches) > 1:
        sys.exit(f"release {rel.get('tag_name')}: {len(patches)} .dqxipatch files ({', '.join(patches)}), "
                 "only one expected")
    name = patches[0]
    data = _get(assets[name]["browser_download_url"], accept="application/octet-stream")
    sha = hashlib.sha256(data).hexdigest()
    if name + ".sha256" in assets:
        want = _get(assets[name + ".sha256"]["browser_download_url"],
                    accept="application/octet-stream").decode("ascii", "replace").split()[0].lower()
        if want != sha:
            sys.exit(f"{name}: SHA-256 {sha} is not the published one ({want})")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            version = str(json.loads(z.read("manifest.json"))["patch_version"])
    except (zipfile.BadZipFile, KeyError, ValueError) as e:
        sys.exit(f"{name}: not a .dqxipatch ({e})")
    out = os.path.join(a.site, "patcher", "patches")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)
    info = {"file": name, "sha256": sha, "version": version.rsplit("-", 1)[-1], "size": len(data),
            "release": rel.get("tag_name"), "release_url": rel.get("html_url")}
    with open(os.path.join(out, "latest.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(info, f, indent=1)
        f.write("\n")
    print(f"published {name} ({len(data)} bytes, {info['version']}), SHA-256 {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

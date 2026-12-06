"""Fetch the forecast data into data/raw/ and check every file against forecast/data_manifest.json.

Usage: python forecast/fetch_data.py            download missing files, then verify all
       python forecast/fetch_data.py --verify   verify only, download nothing

Files that are already present are never downloaded again. A checksum mismatch
is reported, never overwritten. CISA pages can change after a revision. If a
re-downloaded page does not match its checksum, the scored text differs from
the one used here.
"""
import hashlib, json, pathlib, sys, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw"
TIE_COMMIT = "42542d30f459ff1b23e15b654539789427e99611"
TIE_BASE = f"https://raw.githubusercontent.com/center-for-threat-informed-defense/technique-inference-engine/{TIE_COMMIT}"
TIE_PATHS = {"combined_dataset_full_frequency.json": "data/combined_dataset_full_frequency.json",
             "combined_dataset_parent_only.json": "data/combined_dataset_parent_only.json",
             "app.trained.model.zip": "src/tie-web-interface/public/app.trained.model.zip"}


def targets(manifest):
    for name, sha in manifest["attack_stix"].items():
        yield (RAW / "attack-stix" / name,
               f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/{name}", sha)
    for dom in ("mobile", "ics"):
        for name, sha in manifest[f"attack_stix_{dom}"].items():
            yield (RAW / f"attack-stix-{dom}" / name,
                   f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{dom}-attack/{name}", sha)
    for name, sha in manifest["tie_42542d30"].items():
        yield RAW / "tie-42542d30" / name, f"{TIE_BASE}/{TIE_PATHS[name]}", sha
    for name, sha in manifest["cisa"].items():
        yield RAW / "cisa" / name, f"https://www.cisa.gov/news-events/cybersecurity-advisories/{name[:-5]}", sha


def main():
    verify_only = "--verify" in sys.argv[1:]
    manifest = json.loads((ROOT / "forecast/data_manifest.json").read_text())
    bad = 0
    for path, url, sha in targets(manifest):
        if not path.exists():
            if verify_only:
                print(f"MISSING  {path.relative_to(ROOT)}")
                bad += 1
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            req = urllib.request.Request(url, headers={"User-Agent": "forecast-data-fetch"})
            with urllib.request.urlopen(req, timeout=120) as r:
                path.write_bytes(r.read())
            print(f"FETCHED  {path.relative_to(ROOT)}")
        ok = hashlib.sha256(path.read_bytes()).hexdigest() == sha
        bad += not ok
        print(f"{'OK      ' if ok else 'MISMATCH'} {path.relative_to(ROOT)}")
    print(f"{bad} problem(s)")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

"""Read-only baseline/Git comparison. Never refreshes the baseline."""
import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    return result.stdout if result.returncode == 0 else None


def inspect(root, baseline_path):
    raw = baseline_path.read_bytes()
    baseline = json.loads(raw)
    rows = []
    for name, expected in sorted(baseline["activeFileHashes"].items()):
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()):
            raise ValueError("Baseline path escapes the repository")
        data = path.read_bytes() if path.is_file() else None
        blob = git(root, "show", "HEAD:" + name)
        row = {
            "path": name, "expectedSha256": expected,
            "actualSha256": digest(data) if data is not None else None,
            "matches": data is not None and digest(data) == expected,
            "headBlobSha256": digest(blob) if blob is not None else None,
            "headTextMatchesIgnoringCRLF": data is not None and blob is not None
            and data.replace(b"\r\n", b"\n") == blob.replace(b"\r\n", b"\n"),
        }
        rows.append(row)
    histories = {}
    for name in ("src/core/Common.ps1", "src/core/Devices.ps1"):
        revisions = git(root, "log", "-8", "--format=%H", "--", name) or b""
        history = []
        for commit in revisions.decode().splitlines():
            blob = git(root, "show", commit + ":" + name)
            info = git(root, "show", "-s", "--format=%cs %s", commit)
            history.append({
                "commit": commit, "description": info.decode("utf-8").strip(),
                "blobSha256": digest(blob),
                "crlfSha256": digest(blob.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")),
            })
        histories[name] = history
    head = git(root, "rev-parse", "HEAD")
    return {
        "capturedAtUtc": datetime.now(timezone.utc).isoformat(),
        "baselineSha256": digest(raw),
        "head": head.decode().strip() if head else None,
        "total": len(rows), "matching": sum(r["matches"] for r in rows),
        "mismatches": [r["path"] for r in rows if not r["matches"]],
        "files": rows, "gitHistory": histories,
        "limits": [
            "Matching this baseline is not proof of absence of historical modifications.",
            "External copies cannot be identified without their exact bytes or hashes.",
            "CRLF comparison is reported separately and never replaces the baseline hash.",
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = inspect(args.root.resolve(), args.baseline.resolve())
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        if args.output.resolve() == args.baseline.resolve() or args.output.suffix != ".json":
            parser.error("Output must be a different JSON report, never the baseline")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"{report['matching']}/{report['total']} hashes match; report: {args.output}")
    else:
        print(rendered, end="")
    raise SystemExit(0 if not report["mismatches"] else 1)

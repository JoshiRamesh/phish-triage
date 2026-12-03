"""Command-line interface.

Examples:
    python -m phish_triage samples/phish_credential_harvest.eml
    python -m phish_triage samples/*.eml --format md --out reports/
    python -m phish_triage mail.eml --format json --no-enrich
"""

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyse_path
from .report import to_json, to_markdown, to_text

RENDER = {"text": (to_text, ".txt"), "json": (to_json, ".json"), "md": (to_markdown, ".md")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="phish-triage",
                                 description="SOC L1 phishing email triage tool")
    ap.add_argument("emails", nargs="+", help=".eml file(s) to analyse")
    ap.add_argument("-f", "--format", choices=RENDER, default="text")
    ap.add_argument("-o", "--out", help="folder to save reports in")
    ap.add_argument("--no-enrich", action="store_true",
                    help="skip VirusTotal/AbuseIPDB lookups")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    render, ext = RENDER[args.format]
    worst = 0
    for path in args.emails:
        report = analyse_path(path, enrich_ti=not args.no_enrich)
        worst = max(worst, {"LIKELY SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}[report.verdict])
        output = render(report)
        if args.out:
            Path(args.out).mkdir(parents=True, exist_ok=True)
            dest = Path(args.out) / (Path(path).stem + "_report" + ext)
            dest.write_text(output, encoding="utf-8")
            print(f"{report.verdict:<12} {report.score:>3}/100  {path} -> {dest}")
        else:
            print(output)
            print()
    return worst  # exit code: 0 safe, 1 suspicious, 2 malicious (useful in automation)


if __name__ == "__main__":
    sys.exit(main())

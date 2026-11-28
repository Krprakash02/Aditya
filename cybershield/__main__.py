"""Command line: ``python -m cybershield {bootstrap,serve,metrics}``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .config import Settings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cybershield", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap", help="generate synthetic history, train models, seed the database")
    b.add_argument("--force", action="store_true", help="wipe existing data and rebuild")
    b.add_argument("--small", action="store_true", help="small dataset for quick demos (~1 min)")
    s = sub.add_parser("serve", help="run the API + dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--demo-stream", action="store_true", help="continuously simulate incoming complaints")
    sub.add_parser("metrics", help="print offline evaluation metrics")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings()

    if args.cmd == "bootstrap":
        from .bootstrap import bootstrap
        if args.small:
            settings.synth_days, settings.synth_complaints_per_day, settings.synth_syndicates = 90, 80.0, 25
        out = bootstrap(settings, log=print, force=args.force)
        if out.get("skipped"):
            print("Already bootstrapped (use --force to rebuild).")
        else:
            print(f"\nDemo users: {', '.join(out['credentials']['users'][:6])} ... (password: {out['credentials']['password']})")
            print(f"API keys written to {settings.data_dir / 'demo_credentials.json'}")
        return 0
    if args.cmd == "serve":
        # Serving scores 46 rows per call: OpenMP parallelism only adds contention between
        # concurrent requests (and with background scans). Scale with processes instead.
        os.environ.setdefault("OMP_NUM_THREADS", "1")
        import uvicorn
        from .api.app import create_app
        settings.demo_stream = settings.demo_stream or args.demo_stream
        uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="info")
        return 0
    if args.cmd == "metrics":
        path = settings.artifacts_dir / "metrics.json"
        if not path.exists():
            print("No metrics yet - run `python -m cybershield bootstrap` first.", file=sys.stderr)
            return 1
        print(json.dumps(json.loads(path.read_text()), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

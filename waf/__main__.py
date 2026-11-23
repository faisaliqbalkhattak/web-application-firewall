"""Command line entry point:  python -m waf <command>

  train   train the ML models (~2 min, needs data/csic2010)
  serve   run the WAF gateway + dashboard       (default http://127.0.0.1:8000/__waf/)
  demo    run the deliberately vulnerable demo shop (http://127.0.0.1:9000)
  up      train if needed, then start demo shop + WAF together and open the dashboard
  eval    run the full evaluation suite (writes evaluation/results/)
  check   inspect a single URL from the command line
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser

from .ml import MODEL_PATH


def _ensure_model():
    """Make sure a usable trained model exists (train if it is missing or was built with an incompatible scikit-learn)."""
    if MODEL_PATH.exists():
        try:
            from .ml import MLLayer
            MLLayer.load()
            return
        except Exception as e:                      # corrupt file / different scikit-learn version
            print(f"Existing model could not be loaded ({type(e).__name__}); retraining ...")
    else:
        print("No trained model found - training now (about 2 minutes) ...")
    from .train import train
    train()


def _serve(host: str, port: int, upstream: str, reload: bool = False, workers: int = 1):
    import uvicorn
    os.environ["WAF_UPSTREAM"] = upstream
    uvicorn.run("waf.api:app_factory", factory=True, host=host, port=port, log_level="warning", reload=reload, workers=workers)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m waf", description="CyberSentinel WAF")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("train")
    s = sub.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8000)
    s.add_argument("--upstream", default=os.getenv("WAF_UPSTREAM", "http://127.0.0.1:9000"))
    s.add_argument("--workers", type=int, default=1, help="worker processes (each loads its own copy of the model)")
    sub.add_parser("demo")
    u = sub.add_parser("up"); u.add_argument("--no-browser", action="store_true")
    e = sub.add_parser("eval"); e.add_argument("--quick", action="store_true", help="smaller samples, no live HTTP run")
    c = sub.add_parser("check"); c.add_argument("url"); c.add_argument("--method", default="GET"); c.add_argument("--body", default="")
    a = p.parse_args(argv)

    if a.cmd == "train":
        from .train import train
        train()
    elif a.cmd == "serve":
        _ensure_model()
        _serve(a.host, a.port, a.upstream, workers=a.workers)
    elif a.cmd == "demo":
        import uvicorn
        uvicorn.run("demo_app.app:app", host="127.0.0.1", port=9000, log_level="warning")
    elif a.cmd == "up":
        _ensure_model()
        demo = subprocess.Popen([sys.executable, "-m", "uvicorn", "demo_app.app:app", "--host", "127.0.0.1", "--port", "9000",
                                 "--log-level", "warning"])
        print("\n  Demo shop (unprotected):      http://127.0.0.1:9000")
        print("  WAF gateway (protected shop): http://127.0.0.1:8000")
        print("  Dashboard:                    http://127.0.0.1:8000/__waf/\n  Ctrl+C to stop.\n")
        if not a.no_browser:
            import threading
            threading.Timer(2.5, lambda: webbrowser.open("http://127.0.0.1:8000/__waf/")).start()
        try:
            _serve("127.0.0.1", 8000, "http://127.0.0.1:9000")
        finally:
            demo.terminate()
    elif a.cmd == "eval":
        _ensure_model()
        from evaluation.run_eval import run
        run(quick=a.quick)
    elif a.cmd == "check":
        from .engine import Engine
        from .request import Request
        _ensure_model()
        d = Engine.load().inspect(Request.from_url(a.method, a.url, {}, a.body))
        import json
        print(json.dumps(d.as_dict(), indent=2))
    else:
        p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

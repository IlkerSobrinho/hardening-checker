"""CLI: python -m hardening [--root /] [--json] [--fail-under 80]"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .checks import FAIL, PASS, SKIP, WARN, run_all, score

ICON = {PASS: "✅", FAIL: "❌", WARN: "⚠️ ", SKIP: "⏭️ "}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hardening", description="Auditoria de hardening de servidores Linux.")
    p.add_argument("--root", default="/", help="raiz do sistema a auditar (padrão /)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-under", type=int, default=0, help="sai com código 1 se a nota for menor")
    a = p.parse_args(argv)
    res = run_all(Path(a.root))
    s = score(res)
    if a.json:
        print(json.dumps({"score": s, "results": [asdict(r) for r in res]}, indent=2, ensure_ascii=False))
    else:
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
        print(f"Hardening Checker v{__version__}  |  alvo: {a.root}\n")
        for r in res:
            print(f"{ICON[r.status]} [{r.id}] {r.title}  ({r.severity})  - {r.detail}")
            if r.fix:
                print(f"      ↳ correção: {r.fix}")
        n = {k: sum(r.status == k for r in res) for k in (PASS, FAIL, WARN, SKIP)}
        print(f"\nNota: {s}/100  |  {n[PASS]} ok, {n[FAIL]} falhas, {n[WARN]} avisos, {n[SKIP]} ignorados")
    return 1 if s < a.fail_under else 0


if __name__ == "__main__":
    sys.exit(main())

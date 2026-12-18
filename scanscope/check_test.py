# -*- coding: utf-8 -*-
"""
웹 편집기의 '테스트 실행'용. 편집 중인 모듈 하나만으로 IP:포트 한 건을 실제 점검한다.
웹 프로세스가 사용자 코드를 직접 import 하지 않도록 별도 프로세스로 실행된다.

  echo '{"kind":"yaml","key":"x","source":"...","ip":"10.0.0.5","port":8080,
         "service":"http","cfg":{...}}' | python -m scanscope.check_test
→ 표준 출력에 결과 JSON
"""
import json
import logging
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path


def main() -> int:
    req = json.load(sys.stdin)
    lines: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record):
            lines.append(f"{time.strftime('%H:%M:%S')} {record.levelname} {record.getMessage()}")

    logging.getLogger("nmap_audit").addHandler(Capture(logging.INFO))
    logging.getLogger("nmap_audit").setLevel(logging.INFO)

    import nmap_audit as audit
    from scanscope import checks as engine

    out: dict = {"ok": False, "log": lines}
    ext = ".py" if req["kind"] == "python" else ".yaml"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"{req['key']}{ext}"
        path.write_text(req["source"], encoding="utf-8")
        mf = engine.ModuleFile(req["key"], req["kind"], path, "user")
        try:
            check = engine.load_file(mf)
        except Exception as e:
            out["error"] = f"모듈을 불러오지 못했습니다: {type(e).__name__}: {e}"
            print(json.dumps(out, ensure_ascii=False))
            return 0
        cfg = audit.ProbeConfig(**{k: v for k, v in (req.get("cfg") or {}).items()
                                   if k in audit.ProbeConfig.__dataclass_fields__})
        prober = audit.Prober(cfg, silent_limit=0, subnet_limit=0,
                              checks=engine.CheckSet(checks=[check]))
        prober._local.trace = []
        rec = audit.PortRecord(ip=req["ip"], port=int(req["port"]), protocol="tcp", state="open",
                               service=req.get("service", ""))
        result = prober.probe(rec)
        out.update(ok=True, result=asdict(result), trace=prober._local.trace,
                   applied=bool(prober._local.trace))
    print(json.dumps(out, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

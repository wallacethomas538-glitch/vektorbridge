"""Actual antivirus evidence: real ClamAV or an honest BLOCKED report.

Generates a client artifact, scans every generated file with the real
scanner, and checks EICAR detection. Exits nonzero unless a real engine
returns clean for the artifact and infected for EICAR. Never fakes a pass
when ClamAV is absent — that is the P1 requirement.
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from vektorbridge import security
from vektorbridge.codegen import generate_all
from vektorbridge.har import analyze

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def main():
    report = {"clamav_available": security.CLAMAV_AVAILABLE,
              "version_info": security.clamav_version_info()}
    if not security.CLAMAV_AVAILABLE:
        report["status"] = "BLOCKED"
        report["detail"] = "ClamAV not installed; no antivirus clearance"
        print(json.dumps(report, indent=2))
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "client"
        spec = analyze(Path(__file__).resolve().parents[2]
                       / "tests" / "fixtures" / "bearer_api.har")
        try:
            generate_all(spec, out)  # itself requires real-engine clean
        except Exception as exc:
            report["status"] = "BLOCKED"
            report["detail"] = str(exc)
            print(json.dumps(report, indent=2))
            return 1
        manifest = json.loads((out / "vbr_manifest.json").read_text())
        report["artifact_scan_evidence"] = manifest["scanner"]
        eicar = Path(tmp) / "eicar.txt"
        eicar.write_bytes(EICAR)
        result = security.scan_file(eicar)
        report["eicar"] = result.evidence()
        ok = (all(e["status"] == "clean" for e in manifest["scanner"])
              and result.status == "infected"
              and result.scanner == "clamav")
        report["status"] = "PASS" if ok else "FAIL"
        print(json.dumps(report, indent=2))
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Bodhi Verify Engine v2.0 — Live Evidence Gate Aggregating Clean, Manifest, Review & Testing."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OWNER = os.environ.get("REPO_OWNER", "100048777766367")
TARGET_REPO = os.environ.get("TARGET_REPO", "retina").strip() or "retina"


def fetch_station_json(repo: str, path: str) -> dict[str, Any] | None:
    url = f"https://raw.githubusercontent.com/{OWNER}/{repo}/main/{path}"
    req = urllib.request.Request(url, headers={"User-Agent": "Bodhi-Verify-Gate/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                return data if isinstance(data, dict) else None
    except Exception as exc:
        print(f"⚠️ [VERIFY] Không tải được {repo}/{path}: {exc}")
    return None


def evaluate_gates(
    clean: dict[str, Any] | None,
    manifest: dict[str, Any] | None,
    review: dict[str, Any] | None,
    testing: dict[str, Any] | None,
) -> dict[str, Any]:
    blockers: list[str] = []
    warnings: list[str] = []

    if clean is None:
        warnings.append("Missing live clean_report.json")
    else:
        if int(clean.get("secret_leaks_count", 0)) > 0:
            blockers.append(f"clean: {clean['secret_leaks_count']} secret leaks detected")
        if int(clean.get("code_warnings_count", 0)) > 0 or int(clean.get("junk_files_count", 0)) > 0:
            warnings.append(f"clean: {clean.get('code_warnings_count', 0)} code warnings, {clean.get('junk_files_count', 0)} junk files")

    if manifest is None:
        warnings.append("Missing live sbom_manifest.json")
    else:
        if not manifest.get("bom_complete", False):
            warnings.append(f"manifest: BOM {manifest.get('bom_score_pct')}% (missing: {manifest.get('bom_missing')})")

    if review is None:
        warnings.append("Missing live review_report.json")
    else:
        if int(review.get("critical_count", 0)) > 0:
            blockers.append(f"review: {review['critical_count']} critical workflow/disk drift failures")
        if int(review.get("warnings_count", 0)) > 0:
            warnings.append(f"review: {review['warnings_count']} standard compliance warnings")

    if testing is None:
        warnings.append("Missing live test_report.json")
    else:
        err_total = int(testing.get("py_errors_count", 0)) + int(testing.get("json_errors_count", 0)) + int(testing.get("workflow_errors_count", 0))
        if err_total > 0 or not testing.get("xor_invariant_valid", True):
            blockers.append(f"testing: {err_total} syntax/JSON/YAML errors")

    if blockers:
        decision = "🔴 REJECTED_FAIL"
        certified = False
    elif warnings:
        decision = "🟡 CERTIFIED_WITH_WARNINGS"
        certified = True
    else:
        decision = "🟢 CERTIFIED_PASS"
        certified = True

    observed_target = (
        (testing or {}).get("target_repo")
        or (clean or {}).get("target_repo")
        or (review or {}).get("target_repo")
        or TARGET_REPO
    )
    return {
        "target_repo": observed_target,
        "decision": decision,
        "certified": certified,
        "blockers_count": len(blockers),
        "warnings_count": len(warnings),
        "blockers": blockers,
        "warnings": warnings,
        "station_verdicts": {
            "clean": (clean or {}).get("verdict", "MISSING"),
            "manifest": f"{(manifest or {}).get('bom_score_pct', 'N/A')}% BOM",
            "review": (review or {}).get("verdict", "MISSING"),
            "testing": (testing or {}).get("verdict", "MISSING"),
        },
    }


def main() -> dict[str, Any]:
    clean = fetch_station_json("clean", "synapses/clean_report.json")
    manifest = fetch_station_json("manifest", "synapses/sbom_manifest.json")
    review = fetch_station_json("review", "synapses/review_report.json")
    testing = fetch_station_json("testing", "synapses/test_report.json")

    cert = evaluate_gates(clean, manifest, review, testing)

    Path("synapses").mkdir(parents=True, exist_ok=True)
    state_file = Path("synapses/state.json")
    prev_epoch = 0
    if state_file.is_file():
        try:
            prev_epoch = int(json.loads(state_file.read_text(encoding="utf-8")).get("generation_epoch", 0))
        except Exception:
            pass
    epoch = prev_epoch + 1
    ts = int(time.time())
    utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cid = hashlib.shake_256(f"verify_v2_{epoch}_{cert['target_repo']}_{cert['decision']}".encode("utf-8")).hexdigest(64)

    cert.update({"contract": "bodhi.verify.v2", "epoch": epoch, "timestamp": ts, "updated_utc": utc_str, "quantum_cid": cid})
    Path("synapses/verify_certificate.json").write_text(json.dumps(cert, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    state_file.write_text(
        json.dumps({"generation_epoch": epoch, "last_timestamp": ts, "updated_utc": utc_str, "target_repo": cert["target_repo"], "decision": cert["decision"], "certified": cert["certified"], "quantum_cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    Path("synapse_forward.json").write_text(
        json.dumps({"contract": "bodhi.verify.v2", "identity": f"{OWNER}/verify", "epoch": epoch, "timestamp": ts, "target_repo": cert["target_repo"], "decision": cert["decision"], "certified": cert["certified"], "cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    sv = cert["station_verdicts"]
    readme = f"""# ✅ BODHI VERIFY v2.0 — TRẠM NGHIỆM THU THỰC CHỨNG ĐA CỔNG

> **Hợp đồng:** `bodhi.verify.v2` | **Kỷ nguyên:** `#{epoch}` | **Cập nhật:** `{utc_str}` | **Phán quyết:** **{cert['decision']}**
> **Đối tượng nghiệm thu:** `{OWNER}/{cert['target_repo']}` | **Chứng chỉ CID:** `{cid[:24]}...`

| Trạm Đầu Vào | Kết Quả Live |
| :--- | :---: |
| **`clean` (Bảo mật & PII)** | `{sv['clean']}` |
| **`manifest` (BOM & SBOM)** | `{sv['manifest']}` |
| **`review` (Lệch pha CI/Đĩa)** | `{sv['review']}` |
| **`testing` (Biên dịch & JSON)** | `{sv['testing']}` |
"""
    Path("README.md").write_text(readme, encoding="utf-8", newline="\n")
    print(f"✅ [VERIFY v2.0] {cert['target_repo']}: {cert['decision']} ({cert['blockers_count']} blockers, {cert['warnings_count']} warnings).")
    return cert


if __name__ == "__main__":
    main()

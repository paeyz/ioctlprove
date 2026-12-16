#!/usr/bin/env python3
"""블라인드 표본 검증 — 분석기와 독립된 사람 판단으로 판정 정확도·접근 인식률을 잰다."""
import argparse
import datetime
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402

OUTDIR = ROOT / "private" / "blind_review"


def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try:
            o[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return o


def ctx(path, line, before=14, after=6):
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "(소스 없음)"
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "\n".join(f"{i:>5}{'>' if i == line else ' '} {lines[i - 1]}" for i in range(lo, hi + 1))


def make(a):
    rnd = random.Random(a.seed)
    specs = json.loads((ROOT / a.set).read_text())
    obls, cases = [], []
    for sp in specs:
        drv, usr, hdr = rd(sp["driver"]), rd(sp["user"]), rd(sp["header"])
        if not drv:
            continue
        usr = usr or dict(hdr) or dict(drv)
        du = defuse.analyze(usr, drv, hdr)
        res = safety.analyze(usr, drv, hdr)
        files = {}
        for c in du["cases"]:
            if c.get("supported") and c.get("accesses"):
                f = c["accesses"][0].get("file")
                lm = files.setdefault(c["ioctl"], {})
                for x in list(c.get("accesses") or []) + list(c.get("copy_sites") or []):
                    if x.get("line") and x.get("file"):
                        lm.setdefault(x["line"], x["file"])
                lm.setdefault(None, f)
                cases.append({"target": sp["name"], "ioctl": c["ioctl"], "file": f,
                              "function": c.get("processing_function"),
                              "recognized": sorted({x["line"] for x in c["accesses"]})})
        for vc in res["cases"]:
            for o in vc.get("S_obligations") or []:
                st = (o.get("direct") or {}).get("status")
                if st in ("sat", "unsat") and o.get("kind") in ("buffer-length", "copy-length"):
                    lm = files.get(vc["ioctl"]) or {}
                    obls.append({"target": sp["name"], "ioctl": vc["ioctl"],
                                 "file": lm.get(o.get("line")) or lm.get(None),
                                 "line": o.get("line"), "obligation": o.get("obligation"),
                                 "status": st})
    uns = [o for o in obls if o["status"] == "unsat"]
    sat = [o for o in obls if o["status"] == "sat"]
    pick = rnd.sample(uns, min(len(uns), a.n - min(2, len(sat)))) + rnd.sample(sat, min(2, len(sat)))
    rnd.shuffle(pick)
    cpick = rnd.sample(cases, min(len(cases), max(3, a.n // 4)))
    day = datetime.date.today().isoformat()
    d = OUTDIR / day
    d.mkdir(parents=True, exist_ok=True)
    md, key, labels = [f"# 블라인드 검토 패킷 ({day}, seed {a.seed})\n",
                       "분석기 판정은 없다. 각 의무에 대해 **원본 코드만 보고** 안전/취약/불명을 적고,\n"
                       "접근 인식 패킷에는 그 처리 함수에서 **입력 버퍼를 읽거나 쓰는 줄 번호**를 모두 적는다.\n"
                       "라벨은 labels.json 에 적는다. key.json 은 채점 전까지 열지 않는다.\n"], {}, {}
    for i, o in enumerate(pick, 1):
        pid = f"O{i:02d}"
        md.append(f"\n## {pid} — {o['target']} / {o['ioctl']} / 줄 {o['line']}\n")
        md.append(f"의무: `{o['obligation']}` (입력길이 = 사용자가 준 입력 버퍼 길이)\n")
        md.append("```c\n" + (ctx(o["file"], o["line"]) if o["file"] else "(파일 미상)") + "\n```\n")
        key[pid] = {"status": o["status"], **{k: o[k] for k in ("target", "ioctl", "line")}}
        labels[pid] = {"verdict": "safe | vulnerable | unsure", "note": ""}
    for j, c in enumerate(cpick, 1):
        pid = f"A{j:02d}"
        md.append(f"\n## {pid} — 접근 인식: {c['target']} / {c['ioctl']} / 함수 {c['function']} ({c['file']})\n")
        md.append("이 IOCTL 처리 중 입력 버퍼에 접근하는 줄 번호를 모두 적는다.\n")
        key[pid] = {"recognized": c["recognized"], **{k: c[k] for k in ("target", "ioctl", "function")}}
        labels[pid] = {"access_lines": [], "note": ""}
    (d / "packets.md").write_text("".join(md), encoding="utf-8")
    (d / "key.json").write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    if not (d / "labels.json").exists():
        (d / "labels.json").write_text(json.dumps(labels, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"패킷 {len(pick)} 의무 + {len(cpick)} 접근 인식 → {d}")


def score(a):
    d = Path(a.score)
    key = json.loads((d / "key.json").read_text())
    lab = json.loads((d / "labels.json").read_text())
    agree = total = 0
    rec_hit = rec_all = 0
    rows = []
    for pid, k in key.items():
        l = lab.get(pid) or {}
        if pid.startswith("O"):
            v = (l.get("verdict") or "").strip()
            if v not in ("safe", "vulnerable"):
                continue
            total += 1
            ok = (v == "safe") == (k["status"] == "unsat")
            agree += ok
            if not ok:
                rows.append(f"  불일치 {pid}: 사람 {v} / 분석기 {k['status']}  ({k['ioctl']} 줄 {k['line']})")
        else:
            want = set(l.get("access_lines") or [])
            if not want:
                continue
            got = set(k["recognized"])
            rec_all += len(want)
            rec_hit += len(want & got)
            miss = sorted(want - got)
            if miss:
                rows.append(f"  인식 누락 {pid}: {miss}  ({k['ioctl']})")
    print(f"판정 일치율 : {agree}/{total}" + (f" = {agree / total:.0%}" if total else ""))
    print(f"접근 인식률 : {rec_hit}/{rec_all}" + (f" = {rec_hit / rec_all:.0%}" if rec_all else ""))
    print("\n".join(rows))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--make", action="store_true")
    ap.add_argument("--n", type=int, default=12)
    ap.add_argument("--seed", type=int, default=32)
    ap.add_argument("--set", default="experiments/driver_hunt/targets.json")
    ap.add_argument("--score")
    a = ap.parse_args()
    if a.score:
        score(a)
    elif a.make:
        make(a)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()

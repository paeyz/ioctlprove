"""CLI: 소스에서 IOCTL 경계를 매핑해 JSON으로 출력한다."""

import argparse
import json
import sys
from pathlib import Path


def _read(paths):
    files = {}
    for p in paths or []:
        files[str(p)] = Path(p).read_bytes()
    return files


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="ioctl_fw", add_help=True)
    ap.add_argument("--user", nargs="+", required=True, help="사용자 프로그램 소스")
    ap.add_argument("--driver", nargs="+", required=True, help="드라이버 소스")
    ap.add_argument("--header", nargs="*", default=[], help="IOCTL/장치명 정의 헤더 (복수 가능)")
    ap.add_argument("--out", default=None, help="JSON 출력 파일 (기본: stdout)")
    args = ap.parse_args(argv)

    from . import mapper
    try:
        result = mapper.analyze(_read(args.user), _read(args.driver), _read(args.header))
    except OSError as e:
        print(f"파일 오류: {e}", file=sys.stderr)
        return 2

    result["files"] = {"user": args.user, "driver": args.driver, "header": args.header}
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"작성됨: {args.out}  (매칭 {result['capabilities']['matched']}건)")
    else:
        print(text)
    return 0 if result["capabilities"]["matched"] else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Пишет ServerBinaries/manifest.json для бандла: версия rulesd, api и sha256 каждого бинаря.

Вызывается из `make server`. Приложение сверяет sha256 перед загрузкой на сервер и
проверяет, что api встроенного rulesd совпадает с тем, что понимает RulesdClient.
"""
import hashlib
import json
import pathlib
import re
import sys


def api_version(repo_root: pathlib.Path) -> int:
    src = (repo_root / "server/internal/cli/cli.go").read_text(encoding="utf-8")
    m = re.search(r"const APIVersion = (\d+)", src)
    if not m:
        sys.exit("не нашёл APIVersion в server/internal/cli/cli.go")
    return int(m.group(1))


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: server_manifest.py DIR VERSION")
    out_dir = pathlib.Path(sys.argv[1])
    version = sys.argv[2]
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    files = {}
    for arch in ("amd64", "arm64"):
        name = f"rulesd_linux_{arch}"
        data = (out_dir / name).read_bytes()
        files[arch] = {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    manifest = {"rulesd": version, "api": api_version(repo_root), "files": files}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

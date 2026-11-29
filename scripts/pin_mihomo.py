#!/usr/bin/env python3
"""Закрепляет версию mihomo в VPSManager/Services/Chain/ComponentStore.swift (enum MihomoPin).

    python3 scripts/pin_mihomo.py            # последний релиз
    python3 scripts/pin_mihomo.py v1.19.17   # конкретный тег

Скачивает оба файла (linux amd64-compatible и arm64), сам считает SHA-256, сверяет с digest, который
публикует GitHub, и переписывает tag и sha256ByArch. Изменение потом просматривается и коммитится, как
обновление Package.resolved.
"""
import hashlib
import json
import pathlib
import re
import sys
import urllib.request

REPO = "MetaCubeX/mihomo"
TARGET = pathlib.Path(__file__).resolve().parent.parent / "VPSManager/Services/Chain/ComponentStore.swift"


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "vpsmanager-pin"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def main() -> None:
    tag = sys.argv[1] if len(sys.argv) > 1 else None
    path = f"tags/{tag}" if tag else "latest"
    release = json.loads(fetch(f"https://api.github.com/repos/{REPO}/releases/{path}"))
    tag = release["tag_name"]
    wanted = {
        "amd64": f"mihomo-linux-amd64-compatible-{tag}.gz",
        "arm64": f"mihomo-linux-arm64-{tag}.gz",
    }
    assets = {a["name"]: a for a in release["assets"]}
    pins = {}
    for arch, name in wanted.items():
        asset = assets.get(name)
        if asset is None:
            sys.exit(f"в релизе {tag} нет {name}")
        data = fetch(asset["browser_download_url"])
        digest = hashlib.sha256(data).hexdigest()
        published = (asset.get("digest") or "").removeprefix("sha256:")
        if published and published != digest:
            sys.exit(f"{name}: SHA-256 не совпал с digest GitHub ({digest} != {published})")
        pins[arch] = digest
        print(f"{name}: {digest}")

    src = TARGET.read_text(encoding="utf-8")
    src, n1 = re.subn(r"static let tag: String\? = [^\n]*", f'static let tag: String? = "{tag}"', src)
    body = ", ".join(f'.{arch}: "{pins[arch]}"' for arch in ("amd64", "arm64"))
    src, n2 = re.subn(r"static let sha256ByArch: \[ServerArch: String\] = [^\n]*",
                      f"static let sha256ByArch: [ServerArch: String] = [{body}]", src)
    if n1 != 1 or n2 != 1:
        sys.exit("не нашёл MihomoPin.tag / sha256ByArch в ComponentStore.swift")
    TARGET.write_text(src, encoding="utf-8")
    print(f"закреплён mihomo {tag}")


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
set -euo pipefail

ARCH="${1:-amd64}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

mkdir -p assets/geodata assets/rules assets/ui

curl_api() {
  local url="$1"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    curl -fsSL \
      -H "Accept: application/vnd.github+json" \
      -H "Authorization: Bearer ${GITHUB_TOKEN}" \
      -H "User-Agent: mihomo-gw-builder" \
      "${url}"
  else
    curl -fsSL \
      -H "Accept: application/vnd.github+json" \
      -H "User-Agent: mihomo-gw-builder" \
      "${url}"
  fi
}

echo "==> [1/4] 下载 MetaCubeX/mihomo (linux/${ARCH})"
RELEASE_JSON="$(curl_api "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest")"
MIHOMO_URL="$(python3 -c '
import json, re, sys
arch = sys.argv[1]
data = json.load(sys.stdin)
assets = data.get("assets", [])
patterns = [
    rf"^mihomo-linux-{re.escape(arch)}-v\d+\.\d+\.\d+\.gz$",
    rf"^mihomo-linux-{re.escape(arch)}-compatible-v\d+\.\d+\.\d+\.gz$",
    rf"^mihomo-linux-{re.escape(arch)}-.*\.gz$",
]
for pat in patterns:
    for a in assets:
        name = a.get("name", "")
        if re.match(pat, name) and "go120" not in name and "go121" not in name and "alpha" not in name:
            print(a["browser_download_url"])
            sys.exit(0)
for a in assets:
    name = a.get("name", "")
    if name.startswith(f"mihomo-linux-{arch}-") and name.endswith(".gz"):
        print(a["browser_download_url"])
        sys.exit(0)
sys.exit(1)
' "${ARCH}" <<< "${RELEASE_JSON}")"

if [[ -z "${MIHOMO_URL}" ]]; then
  echo "ERROR: 未能从 MetaCubeX/mihomo releases 找到 linux/${ARCH} 二进制" >&2
  exit 1
fi
curl -fsSL "${MIHOMO_URL}" -o /tmp/mihomo.gz
gzip -dc /tmp/mihomo.gz > assets/mihomo
rm -f /tmp/mihomo.gz
chmod +x assets/mihomo
echo "    mihomo version: $(assets/mihomo -v | head -n 1 || true)"

echo "==> [2/4] 下载 Zashboard 前端静态资源"
ZASH_JSON="$(curl_api "https://api.github.com/repos/Zephyruso/zashboard/releases/latest")"
ZASH_TAG="$(python3 -c 'import json, sys; print(json.load(sys.stdin).get("tag_name", "latest"))' <<< "${ZASH_JSON}")"
curl -fsSL "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip" -o /tmp/zashboard-dist.zip
rm -rf /tmp/zash_unpack assets/ui/*
mkdir -p /tmp/zash_unpack
unzip -q /tmp/zashboard-dist.zip -d /tmp/zash_unpack
if [[ -f /tmp/zash_unpack/dist/index.html ]]; then
  cp -a /tmp/zash_unpack/dist/. assets/ui/
else
  cp -a /tmp/zash_unpack/. assets/ui/
fi
printf '%s\n' "${ZASH_TAG}" > assets/ui/.version
rm -rf /tmp/zash_unpack /tmp/zashboard-dist.zip

echo "==> [3/4] 下载 MetaCubeX GeoIP / GeoSite / Country.mmdb"
GEODATA_BASE="https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
curl -fsSL "${GEODATA_BASE}/geoip.dat" -o assets/geodata/geoip.dat
curl -fsSL "${GEODATA_BASE}/geosite.dat" -o assets/geodata/geosite.dat
curl -fsSL "${GEODATA_BASE}/country.mmdb" -o assets/geodata/country.mmdb

echo "==> [4/4] 下载默认 11 个 .mrs 规则集"
RULES_BASE="https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo"
declare -A RULE_MAP=(
  ["github_domain.mrs"]="geosite/github.mrs"
  ["ai_domain.mrs"]="geosite/category-ai-!cn.mrs"
  ["google_domain.mrs"]="geosite/google.mrs"
  ["youtube_domain.mrs"]="geosite/youtube.mrs"
  ["netflix_domain.mrs"]="geosite/netflix.mrs"
  ["telegram_ip.mrs"]="geoip/telegram.mrs"
  ["category_pt.mrs"]="geosite/category-pt.mrs"
  ["ads_domain.mrs"]="geosite/category-ads-all.mrs"
  ["private_domain.mrs"]="geosite/private.mrs"
  ["cn_domain.mrs"]="geosite/cn.mrs"
  ["cn_ip.mrs"]="geoip/cn.mrs"
)
for local_name in "${!RULE_MAP[@]}"; do
  remote_path="${RULE_MAP[$local_name]}"
  curl -fsSL "${RULES_BASE}/${remote_path}" -o "assets/rules/${local_name}"
done

echo "==> 校验离线资源完整性"
test -s assets/mihomo
test -s assets/ui/index.html
test -s assets/geodata/geoip.dat
test -s assets/geodata/geosite.dat
test -s assets/geodata/country.mmdb
for local_name in "${!RULE_MAP[@]}"; do
  test -s "assets/rules/${local_name}"
done
echo "==> 所有离线打包资源准备完成"

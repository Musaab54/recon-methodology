#!/usr/bin/env bash
# recon.sh - 9-stage bug bounty recon pipeline
# Usage: ./recon.sh <domain> [output_dir]
# Only run against targets you are authorized to test (in-scope bug bounty programs, your own assets).

set -uo pipefail

DOMAIN="${1:-}"
OUT="${2:-recon-$DOMAIN-$(date +%Y%m%d)}"

if [[ -z "$DOMAIN" ]]; then
  echo "Usage: $0 <domain> [output_dir]"
  exit 1
fi

REQUIRED=(curl jq httpx naabu dirsearch gau uro nuclei gf dnsx)
for tool in "${REQUIRED[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || { echo "[!] Missing tool: $tool"; exit 1; }
done

mkdir -p "$OUT"/{subs,hosts,ports,dirs,urls,js,nuclei,gf}
log() { echo -e "\n[+] $(date +%H:%M:%S) $*"; }

# 1. Certificate transparency subdomain discovery
log "Stage 1: subdomains from crt.sh"
curl -s "https://crt.sh/?q=%25.$DOMAIN&output=json" \
  | jq -r '.[].name_value' 2>/dev/null \
  | sed 's/\*\.//g' | tr '[:upper:]' '[:lower:]' | sort -u > "$OUT/subs/crtsh.txt"
if command -v amass >/dev/null 2>&1; then
  amass enum -passive -d "$DOMAIN" -silent -o "$OUT/subs/amass.txt" 2>/dev/null
fi
cat "$OUT"/subs/*.txt 2>/dev/null | grep -E "(^|\.)${DOMAIN//./\\.}$" | sort -u > "$OUT/subs/all.txt"
dnsx -l "$OUT/subs/all.txt" -silent > "$OUT/subs/resolved.txt"
echo "    $(wc -l < "$OUT/subs/all.txt") found, $(wc -l < "$OUT/subs/resolved.txt") resolve"

# 2. Live host detection
log "Stage 2: live hosts"
httpx -l "$OUT/subs/resolved.txt" -silent -status-code -title -tech-detect \
  -o "$OUT/hosts/httpx-full.txt" >/dev/null
awk '{print $1}' "$OUT/hosts/httpx-full.txt" | sort -u > "$OUT/hosts/live.txt"
echo "    $(wc -l < "$OUT/hosts/live.txt") live"

# 3. Port scanning (top 1000)
log "Stage 3: port scan"
naabu -l "$OUT/subs/resolved.txt" -top-ports 1000 -silent -o "$OUT/ports/open.txt" >/dev/null

# 4. Directory brute-forcing
log "Stage 4: directory brute-force"
dirsearch -l "$OUT/hosts/live.txt" -q --format=plain -o "$OUT/dirs/dirsearch.txt" >/dev/null 2>&1

# 5. Historical URL collection
log "Stage 5: historical URLs"
gau --subs "$DOMAIN" > "$OUT/urls/gau.txt" 2>/dev/null

# 6. Deduplication
log "Stage 6: dedupe"
uro -i "$OUT/urls/gau.txt" -o "$OUT/urls/unique.txt"
echo "    $(wc -l < "$OUT/urls/gau.txt") -> $(wc -l < "$OUT/urls/unique.txt") URLs"

# 7. JavaScript file extraction
log "Stage 7: JS files"
grep -iE '\.js(\?|$)' "$OUT/urls/unique.txt" | sort -u > "$OUT/js/js-urls.txt"
httpx -l "$OUT/js/js-urls.txt" -silent -mc 200 -o "$OUT/js/live-js.txt" >/dev/null

# 8. Nuclei scanning
log "Stage 8: nuclei"
nuclei -l "$OUT/hosts/live.txt" -severity low,medium,high,critical -silent \
  -o "$OUT/nuclei/findings.txt" >/dev/null

# 9. Parameter categorization with gf
log "Stage 9: gf patterns"
for p in xss sqli ssrf redirect lfi rce idor; do
  gf "$p" < "$OUT/urls/unique.txt" > "$OUT/gf/$p.txt" 2>/dev/null
  [[ -s "$OUT/gf/$p.txt" ]] || rm -f "$OUT/gf/$p.txt"
done

log "Done. Summary:"
printf "    %-20s %s\n" \
  "Subdomains" "$(wc -l < "$OUT/subs/all.txt")" \
  "Live hosts" "$(wc -l < "$OUT/hosts/live.txt")" \
  "Open ports" "$(wc -l < "$OUT/ports/open.txt" 2>/dev/null || echo 0)" \
  "Unique URLs" "$(wc -l < "$OUT/urls/unique.txt")" \
  "Live JS files" "$(wc -l < "$OUT/js/live-js.txt" 2>/dev/null || echo 0)" \
  "Nuclei findings" "$(wc -l < "$OUT/nuclei/findings.txt" 2>/dev/null || echo 0)"
echo "    Output: $OUT/"

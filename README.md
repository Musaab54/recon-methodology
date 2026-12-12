# Recon Methodology

A 9-stage reconnaissance pipeline I use on in-scope bug bounty targets. It takes one root domain and turns it into a prioritized list of live hosts, URLs, JS files and parameters worth testing by hand.

> Only run this against assets you are authorized to test: in-scope bug bounty programs or systems you own.

## Pipeline

| # | Stage | Tool(s) | Output |
|---|-------|---------|--------|
| 1 | Subdomain discovery (certificate transparency + passive) | crt.sh, Amass, dnsx | `subs/all.txt`, `subs/resolved.txt` |
| 2 | Live host detection | httpx | `hosts/live.txt` (+ status, title, tech) |
| 3 | Port scanning | naabu | `ports/open.txt` |
| 4 | Directory brute-forcing | dirsearch | `dirs/dirsearch.txt` |
| 5 | Historical URL collection | gau | `urls/gau.txt` |
| 6 | Deduplication | uro | `urls/unique.txt` |
| 7 | JavaScript file extraction | grep + httpx | `js/live-js.txt` |
| 8 | Template-based vulnerability scanning | Nuclei | `nuclei/findings.txt` |
| 9 | Parameter categorization | gf | `gf/xss.txt`, `gf/sqli.txt`, `gf/ssrf.txt`, ... |

## Why this order

- **Wide first, then narrow.** Stages 1 to 3 map the attack surface; stages 5 to 7 collect what each host exposes; stages 8 and 9 point to where manual testing should start.
- **Resolve before probing.** Only subdomains that resolve go to httpx and naabu, which saves time and noise.
- **Dedupe before analysis.** gau often returns tens of thousands of near-identical URLs; uro collapses them so gf and manual review stay manageable.
- **Automation finds leads, not bugs.** Nuclei and gf output is a starting list. Every finding is verified manually (usually in Burp Suite) before it gets reported.

## Usage

```bash
chmod +x recon.sh
./recon.sh example.com            # output goes to recon-example.com-YYYYMMDD/
./recon.sh example.com my-output  # custom output folder
```

### Requirements

Go-based tools from ProjectDiscovery and others, plus `curl` and `jq`:

```bash
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/gf@latest      # plus Gf-Patterns
pip install uro dirsearch
# optional: amass
```

I run it from a Kali Linux instance on AWS EC2.

## Results in practice

- Used this pipeline to map a public HackerOne program's surface and flag high-priority targets (exposed S3 buckets, an OAuth2 proxy) for manual testing.
- I also found and reported a reflected XSS through Open Bug Bounty, using XSS-focused scanning (Dalfox, XSStrike) followed by manual verification.

## Next steps

- [ ] Add screenshotting of live hosts
- [ ] Diff mode: alert only on new subdomains or endpoints since the last run
- [ ] Optional Dalfox stage on `gf/xss.txt`

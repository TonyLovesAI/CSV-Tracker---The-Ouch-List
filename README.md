# 🔥 The Ouch List

**Live CVE dashboard that runs on your own PC.**
*ViBe C0ded by sL4sha*

![The Ouch List in action](the_ouch_list_demo.gif)

The Ouch List shows newly published vulnerabilities (CVEs) as they come in. For each one it shows the CVSS score, the affected platform, a one-line TL;DR, whether it's being exploited in the wild, and whether public proof-of-concept (PoC) exploit code exists. It uses a black and orange wireframe theme, and new CVEs drop in at the top while the list slowly scrolls down.

---

## Contents

1. [Quick start](#quick-start)
2. [What's in the folder](#whats-in-the-folder)
3. [Reading the dashboard](#reading-the-dashboard)
4. [Controls and filters](#controls-and-filters)
5. [Microsoft Server only](#microsoft-server-only)
6. [Command-line options](#command-line-options)
7. [NVD API key (recommended)](#nvd-api-key-recommended)
8. [How it works](#how-it-works)
9. [Data sources](#data-sources)
10. [Running on a corporate network](#running-on-a-corporate-network)
11. [Troubleshooting](#troubleshooting)
12. [Security notes](#security-notes)
13. [Customising](#customising)

---

## Quick start

**You need:** Python 3.8 or later. It doesn't need any extra packages (no `pip install`), only the Python standard library.

| OS | How to start |
|---|---|
| Windows | Double-click **`start_ouch_list.bat`** |
| Windows, Microsoft Server view | Double-click **`start_ouch_list_msserver.bat`** |
| macOS / Linux | `chmod +x start_ouch_list.sh` then `./start_ouch_list.sh` |
| Any (manual) | `python ouch_server.py`, then open <http://localhost:8666> |

The first load takes **about 30 to 60 seconds** while the server pulls the last 48 hours of CVEs from NVD. After that it keeps itself up to date.

**Try it with no internet:**

```bash
python ouch_server.py --demo
```

Demo mode fills the dashboard with fake CVEs (IDs start with `CVE-0000-`) and adds a new one every few seconds. Use it to check the look or show it to someone.

Press **Ctrl+C** in the server window to stop it.

---

## What's in the folder

| File | What it does |
|---|---|
| `the_ouch_list.html` | The dashboard page. The server hands it to your browser. |
| `ouch_server.py` | A small local web server. It fetches and combines the live data and serves it to the page. |
| `start_ouch_list.bat` | Windows launcher. It opens the browser and starts the server. |
| `start_ouch_list_msserver.bat` | Windows launcher that opens on the Microsoft Server view with a 7-day window. |
| `start_ouch_list.sh` | macOS / Linux launcher. |
| `README.md` | This file. |

> Keep all the files **in the same folder**. The server looks for `the_ouch_list.html` next to itself.
> Opening the HTML file directly (double-clicking it) **won't show data**. It must be opened through the server at `http://localhost:8666`.

---

## Reading the dashboard

### Header

- **Title and credit tag** at the top left.
- **Status light** at the top right:
  - 🟠 pulsing = **LIVE** (or **DEMO DATA**) and connected. It also shows the time window and how many new CVEs arrived in the last refresh.
  - 🔴 solid = **feed server offline**. The page can't reach `ouch_server.py`.
- **Counters** (these follow the vendor dropdown):

| Counter | Meaning |
|---|---|
| CVEs in window | CVEs published within the look-back window |
| Score > 8 | CVEs scored above 8.0 |
| Score > 6 | CVEs scored above 6.0 and up to 8.0 |
| Exploited in wild | CVEs listed in CISA's KEV catalogue |
| Public PoC | CVEs with at least one public PoC repo on GitHub |
| Last refresh | When the page last pulled data from the server |

- **Source warnings** appear in red under the controls when a data source can't be reached.

### Columns

| Column | What it shows |
|---|---|
| **CVE / published** | The CVE ID (click it to open the NVD page), the publish time in your local time zone, and how long ago that was. |
| **Score** | CVSS base score and severity (CRITICAL, HIGH, MEDIUM or LOW). `—` / UNSCORED means nobody has scored it yet. |
| **Platform** | Affected vendor and product, for example *Fortinet FortiOS* or *Microsoft Windows Server 2022*. Up to 3 are shown, plus "+N more". |
| **TL;DR** | The first useful sentence of the description. Underneath are the CVSS version and source, the CWE weakness type and NVD's status. Click **full description** to expand it. |
| **In the wild** | **⚠ EXPLOITED** when the CVE is in CISA's KEV catalogue, with the date it was added. A **RANSOMWARE** tag shows if CISA links it to ransomware campaigns. **NOT IN KEV** means it isn't confirmed exploited (see below). |
| **PoC** | **PoC × N** = N public GitHub repos with exploit or PoC code (click to open the most-starred one). **none public** = nothing found yet. **checking…** = lookup still in progress. |

### Row colours

| Colour | Rule |
|---|---|
| **Dark red** row | Score **over 8.0** |
| **Red** row | Score **over 6.0**, up to and including 8.0 |
| Plain | 6.0 or below, or not scored yet |

> A score of exactly 8.0 is red, not dark red, because it isn't *over* 8.

### What "NOT IN KEV" means

KEV is CISA's **Known Exploited Vulnerabilities** catalogue. A CVE is only added when CISA has reliable evidence that it's being exploited in real attacks. "NOT IN KEV" means **no confirmed exploitation yet**. It does **not** mean the CVE is safe:

- CISA usually adds CVEs days or weeks after attacks begin, so very new CVEs almost always show NOT IN KEV.
- CISA also needs a clear fix or mitigation before listing a CVE.
- **High score + public PoC + not in KEV** is often the one to watch. Attackers tend to start using these soon after.

### Live scrolling

- New CVEs **drop in at the top** with an orange flash.
- The list **auto-scrolls slowly downward**. At the bottom it pauses, then jumps back to the top and starts again.
- Scrolling **pauses while your mouse is over the list** so you can read or click.

---

## Controls and filters

| Control | What it does |
|---|---|
| **Vendor dropdown** | *all vendors* / *microsoft (everything)* / *microsoft server*. Your choice is remembered in the browser. |
| **Filter box** | Free-text search across CVE ID, platforms, description and CWE, for example `fortinet`, `sql injection`, `CVE-2026-1234`, `CWE-787`. |
| **Score dropdown** | all scores / score ≥ 4 / score > 6 / score > 8. Unscored CVEs are hidden when a minimum is set. |
| **in the wild only** | Only show CVEs in CISA KEV. |
| **poc only** | Only show CVEs with a public PoC. |
| **auto-scroll: on/off** | Turn the live scrolling on or off. |
| **alert beep: on/off** | Short beep when a **new** CVE scored over 8, or newly in KEV, arrives in your current vendor view. Your browser may need one click on the page before it allows sound. |

All filters can be combined.

---

## Microsoft Server only

Choose **microsoft server** in the vendor dropdown, or:

- **Bookmark** `http://localhost:8666/?vendor=msserver`. The URL setting wins over the remembered one.
- Or double-click **`start_ouch_list_msserver.bat`**.

URL options: `?vendor=all`, `?vendor=ms`, `?vendor=msserver`.

**What counts as "Microsoft Server":** a CVE whose affected product is from Microsoft *and* is one of Windows Server, Exchange, SharePoint, SQL Server, IIS, Hyper-V, Active Directory, System Center, BizTalk, Dynamics, Remote Desktop or DNS.

If NVD hasn't published the affected-product list yet, the dashboard falls back to keywords in the description, such as *Windows Server*, *Exchange Server*, *Netlogon*, *Kerberos*, *LDAP*, *SMB server*, *RRAS*, *MSMQ*, *WSUS*, *AD CS* or *domain controller*. A few borderline CVEs can slip in this way.

> ⚠️ **Patch Tuesday:** Microsoft publishes most CVEs on the **second Tuesday of each month**. With the default 48-hour window, the Microsoft views are often empty between patch days. Use a 7-day window (`--lookback 168`); the MS Server launcher already does this. The week after Patch Tuesday, `--lookback 336` (14 days) is a good choice.

---

## Command-line options

```bash
python ouch_server.py [options]
```

| Option | Default | What it does |
|---|---|---|
| `--lookback HOURS` | `48` | How many hours of newly published CVEs to show (1 to 2880). |
| `--poll SECONDS` | `120` | How often to poll NVD for new CVEs (minimum 30). |
| `--port PORT` | `8666` | Web port. |
| `--host ADDRESS` | `127.0.0.1` | `127.0.0.1` = this PC only. `0.0.0.0` = visible to other PCs on your network. |
| `--poc-recheck SECONDS` | `3600` | How long to wait before re-checking a CVE that had no PoC. |
| `--max-items N` | `1500` | Maximum CVEs kept in memory (the newest are kept). |
| `--demo` | off | Fake data, no internet needed. |
| `--help` | | Show all options. |

The `.bat` and `.sh` launchers pass any extra options through, for example:

```bat
start_ouch_list.bat --lookback 168 --poll 300
```

**Examples**

```bash
python ouch_server.py --lookback 168                 # last 7 days
python ouch_server.py --host 0.0.0.0 --port 9000     # wall screen for the office
python ouch_server.py --lookback 24 --poll 60        # tight, fast-moving view
```

---

## NVD API key (recommended)

Without a key, NVD allows only a few requests per 30 seconds and may return errors when busy. A free key makes polling faster and more reliable.

1. Request one at <https://nvd.nist.gov/developers/request-an-api-key> (it arrives by email).
2. Set it as an environment variable:

   **Windows** (then open a new window):
   ```bat
   setx NVD_API_KEY "your-key-here"
   ```
   **macOS / Linux** (add to `~/.bashrc` or `~/.zshrc` to keep it):
   ```bash
   export NVD_API_KEY=your-key-here
   ```
3. Start the server. The start-up banner shows `NVD key: yes`.

> Don't paste the key into the code or commit it to GitHub.

---

## How it works

```
                ┌───────────────────────── your PC ─────────────────────────┐
 NIST NVD  ───► │                                                           │
 CISA KEV  ───► │  ouch_server.py  ──(JSON /api/cves)──►  browser page      │
 PoC-in-GitHub ►│  (3 background workers + in-memory store)  the_ouch_list  │
 CVE List v5 ─► │                                                           │
                └───────────────────────────────────────────────────────────┘
```

The browser only ever talks to **your local server**. The server does all the internet fetching, combines the results and hands the page one tidy JSON list.

### The server (`ouch_server.py`)

It runs three background workers plus a small web server:

1. **NVD poller** (every `--poll` seconds, default 2 minutes)
   - Asks the NVD CVE API 2.0 for every CVE **published** in the last `--lookback` hours, paging through results and pausing between pages to respect rate limits.
   - For each CVE it picks:
     - **Score**: the first available of CVSS 3.1, 4.0, 3.0 or 2.0, preferring NVD's own "Primary" score.
     - **Platform**: from the vulnerable CPE entries (for example `cpe:2.3:o:microsoft:windows_server_2022` becomes "Microsoft Windows Server 2022").
     - **TL;DR**: the first sentence of the English description, capped at about 190 characters. Generic boilerplate openers like *"A vulnerability was found in X and classified as critical"* are skipped in favour of the next sentence.
     - **CWE** weakness IDs and NVD status.
   - Rejected CVEs are dropped. Information already gathered from the other workers is kept when a CVE is refreshed.
   - Only the newest `--max-items` CVEs are kept.

2. **KEV loader** (on start, then every hour)
   - Downloads CISA's full Known Exploited Vulnerabilities JSON feed. If the CISA site can't be reached, it falls back to CISA's GitHub mirror.
   - Builds a lookup of CVE ID to date added, ransomware use and due date. Every CVE in the list is checked against it.

3. **Enrichment worker** (every 15 seconds, up to 40 CVEs per round, 6 in parallel)
   - **PoC check**: looks up the CVE in the *nomi-sec/PoC-in-GitHub* index. If repos exist, it records the count and the most-starred repo link. CVEs with no PoC are re-checked every `--poc-recheck` seconds, because PoCs often appear a few days after disclosure.
   - **Gap filler**: if NVD hasn't scored a CVE yet, or hasn't listed its platform, it reads the official **CVE List v5** record. That is the score and affected products published by the vendor or the CNA (the organisation that assigned the CVE). These scores show as `CVSS x.x · CNA`. It re-tries every 30 minutes until the gap is filled.

4. **Web server** on `127.0.0.1:8666`

| Path | Returns |
|---|---|
| `/` | The dashboard page |
| `/api/cves` | JSON: mode, timestamps, KEV total, look-back, recent source warnings and the CVE list (newest first) |
| `/api/health` | `{"ok": true}` |

Network errors never crash the server. They are logged in the console and the last few are shown on the page as source warnings, and the worker simply tries again next round.

### The page (`the_ouch_list.html`)

- Calls `/api/cves` **every 30 seconds**.
- Remembers which CVE IDs it has already shown. Anything new is animated in at the top (and beeps if it qualifies and the beep is on).
- Applies the vendor, search, score, in-the-wild and PoC filters in the browser, so filtering is instant.
- Runs the auto-scroll loop and pauses it on hover.
- Saves your vendor choice in the browser's local storage.
- It's a single self-contained file, with no external fonts, scripts or images.

### Timing at a glance

| Thing | How often |
|---|---|
| Page refresh from local server | 30 s |
| New CVEs from NVD | 120 s (`--poll`) |
| KEV catalogue | 1 h |
| PoC / CNA enrichment pass | 15 s |
| Re-check CVEs with no PoC | 1 h (`--poc-recheck`) |

> NVD itself publishes in batches, so CVEs tend to arrive in bursts rather than one at a time.

---

## Data sources

| Data | Source | Notes |
|---|---|---|
| Score, platform, description, CWE | [NIST National Vulnerability Database API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | NVD analysis can lag behind publication by days |
| Fallback score / platform | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) | The vendor or CNA's own data |
| In the wild | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed exploitation only |
| Public PoC | [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Community index of GitHub PoC repos, updated a few times a day |

All of these are free and public, and they don't need an account (the NVD key is optional).

---

## Running on a corporate network

The server needs **outbound HTTPS (port 443)** to:

- `services.nvd.nist.gov`
- `www.cisa.gov`
- `raw.githubusercontent.com`

If your network uses a proxy, set it before starting:

```bat
:: Windows
set HTTPS_PROXY=http://proxy.yourcompany:8080
python ouch_server.py
```
```bash
# macOS / Linux
export HTTPS_PROXY=http://proxy.yourcompany:8080
python3 ouch_server.py
```

If your proxy inspects HTTPS with a company certificate, Python may report certificate errors. Ask IT for the right way to trust the corporate certificate on your machine.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `'python' is not recognized` | Install Python from python.org and tick **Add python.exe to PATH**, or use `py ouch_server.py`. The `.bat` launcher tries `py` automatically. |
| Status shows **feed server offline** | The server isn't running or has stopped. Check its console window, and make sure you opened `http://localhost:8666` and not the HTML file directly. |
| Empty list after a minute | Check for source warnings at the top. It's usually a firewall or proxy, or NVD rate limiting. Add an NVD key, or test with `--demo`. |
| Microsoft view is empty | Normal between Patch Tuesdays. Use `--lookback 168` or the MS Server launcher. |
| `NVD poll failed: HTTP Error 403/503` | NVD rate limit or outage. Add an API key, or raise `--poll`. It recovers by itself. |
| `Address already in use` | Something else is using port 8666. Use `--port 9000`. |
| Lots of "checking…" in the PoC column | Normal just after start-up. The enrichment works through about 40 CVEs every 15 seconds. |
| Many CVEs show `—` / UNSCORED | Very new CVEs often haven't been scored by NVD or the vendor yet. They fill in over time. |
| Beep doesn't play | Click anywhere on the page once. Browsers block sound until you interact with the page. |

---

## Security notes

- By default the server only listens on **127.0.0.1**, so only your PC can see it. Use `--host 0.0.0.0` only on a trusted network. It has no login.
- It **only reads** public data. It doesn't send anything about your environment anywhere.
- **PoC links go to third-party exploit code.** Read, don't run, unless you're in an isolated lab and know what the code does.
- Text from the feeds is escaped before it's shown on the page, and links only point to `nvd.nist.gov` and `github.com`.
- Keep your NVD API key in an environment variable, never in the code or in Git.

---

## Customising

| Want to change… | Where |
|---|---|
| Colours | CSS variables at the top of `the_ouch_list.html` (`--line` = orange, `--red`, `--dred`, …) |
| Red / dark-red thresholds | `sevClass()` in `the_ouch_list.html` |
| Page refresh rate / scroll speed | `REFRESH_MS` and `SCROLL_PX` in `the_ouch_list.html` |
| What counts as "Microsoft Server" | `MS_SERVER_PLAT` and `MS_SERVER_DESC` in `the_ouch_list.html` |
| TL;DR length | `tldr(desc, limit=190)` in `ouch_server.py` |
| Default port, look-back, poll | `argparse` defaults in `main()` in `ouch_server.py` |

---

*The Ouch List · ViBe C0ded by sL4sha*

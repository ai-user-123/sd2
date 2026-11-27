# C++ Web Application SAST/DAST Toolkit (Educational)

A self-contained Python toolkit — no OWASP ZAP, Burp, sqlmap, or cppcheck
dependency — that:

1. **SAST** (`sast_scanner.py`): pattern-based static analysis of C/C++ source
   for 12 common vulnerability classes (buffer overflows, format strings,
   command injection, weak crypto, hardcoded secrets, etc.), each mapped to a CWE.
2. **DAST** (`dast_scanner.py`): dynamic probing of a *running* web app for
   reflected XSS, error-based and boolean-blind SQL injection, path traversal,
   open redirect, missing security headers, CSRF token absence, and HTTP verb
   issues — with a captured request/response **proof-of-concept** for every
   finding (this is the "exploitation" layer: it proves the bug is real and
   reproducible, without weaponizing it for data theft or RCE).
3. **Reporting** (`report_generator.py`): merges everything into one HTML
   report, grouped per application, with severity badges and PoC snippets.
4. **Targets** (`targets.py`): 20 real open-source C++ web
   frameworks/servers you can clone, build, and run locally as lab targets.

## ⚠️ Scope and ethics — read this first

- Only run this against **code and running instances you own or are
  explicitly authorized to test** — e.g. a local checkout you built yourself
  from one of the 20 projects in `targets.py`, running on `localhost`.
- `dast_scanner.py` **refuses to run** against a host unless it resolves to
  loopback/private address space, unless you explicitly pass
  `--i-am-authorized`. That flag is an assertion on your part that you have
  permission — it doesn't grant permission.
- The DAST checks are intentionally **non-destructive**: they confirm a
  vulnerability class exists (e.g. "this parameter reaches a SQL WHERE
  clause unsanitized") via differential responses or error signatures. They
  do not dump database contents, modify data, brute-force credentials, or
  attempt remote code execution.
- Do not point this at third-party production systems, CTF infrastructure
  you haven't been cleared for, or anything you don't control.

## Setup

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

## Usage

List the 20 suggested targets:
```bash
python main.py --list-targets
```

Scan one app's source tree only (SAST):
```bash
python main.py --name "Crow" --source /path/to/crow/checkout
```

Scan one app's running instance only (DAST, localhost):
```bash
python main.py --name "Crow demo" --url http://127.0.0.1:18080
```

Scan both and produce a report:
```bash
python main.py --name "Crow" --source /path/to/crow --url http://127.0.0.1:18080
```

Scan many apps in one pass via a config file:
```bash
python main.py --config apps.json --output security_report.html
```

`apps.json`:
```json
[
  {"name": "Crow",   "source": "/labs/crow",   "url": "http://127.0.0.1:18080"},
  {"name": "Drogon",  "source": "/labs/drogon", "url": "http://127.0.0.1:8080"}
]
```

Run the two engines standalone (useful for debugging a single check):
```bash
python sast_scanner.py /path/to/source -o sast_findings.json
python dast_scanner.py http://127.0.0.1:8080 -o dast_findings.json
```

## Workflow for the 20 target apps

1. Pick an app from `python main.py --list-targets`.
2. Clone it and build its bundled example/demo app (see the `build_hint`
   field in `targets.py`) — this gives you a legal, fully-controlled target.
3. Run it locally on the suggested port (or your own).
4. Add it to `apps.json` with its source path and local URL.
5. Run `python main.py --config apps.json` once you've added all 20.
6. Open `security_report.html`.

## Web frontend (`webapp/`)

A minimal local web UI: enter a target URL, it runs the CSRF + SQL-injection
DAST checks against it, and shows results in the browser — no CLI needed
for repeat scans.

```bash
pip install -r requirements.txt   # adds Flask
cd webapp
python app.py
# -> Scanner UI running at http://127.0.0.1:5000
```

Open `http://127.0.0.1:5000`, type in a URL (a localhost app, or a deployed
one you own/are authorized to test), and click "Run CSRF + SQLi Scan".

- **Localhost/private-network targets** scan immediately, no checkbox needed.
- **Any other target** requires checking "I own this target, or have explicit
  permission to test it" first — unchecked, the scan is refused with a clear
  403 and explanation. This mirrors `dast_scanner.py`'s existing
  `--i-am-authorized` gate; checking the box is your assertion of
  authorization, not something the tool verifies for you.
- Scope is fixed to CSRF + SQL injection (edit `CHECKS` in `webapp/app.py` to
  widen it to any of `headers, verb, csrf, xss, sqli, traversal, redirect`).

**Keep this bound to `127.0.0.1`** (the default) and don't expose it on a
shared or public network — anyone who can load the page can direct this
machine to send scan traffic at whatever URL they type in.

## Arch Linux setup (fresh system, no Python/C++ yet)

```bash
# 1. Update and install build + runtime prerequisites
sudo pacman -Syu --needed base-devel cmake git python python-pip

# 2. Get cpp-httplib (single header, no separate build step needed)
git clone https://github.com/yhirose/cpp-httplib.git ~/cpp-httplib

# 3. Get this toolkit (copy/unzip the files you were given) and install its
#    one Python dependency, in an isolated venv to avoid Arch's "externally
#    managed environment" restriction on system-wide pip installs
cd ~/sast_dast_toolkit
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 4. Compile the intentionally-vulnerable cpp-httplib demo
cd vuln_demo
mkdir -p public_files && echo "hello from readme" > public_files/readme.txt
g++ -std=c++17 -I ~/cpp-httplib vuln_demo.cpp -o vuln_demo -lpthread

# 5. Run it in its own terminal (leave this running)
./vuln_demo
#  -> prints: Vuln demo listening on http://127.0.0.1:1234

# 6. Back in the toolkit folder (new terminal, venv activated), run SAST,
#    DAST, and the combined report:
cd ~/sast_dast_toolkit
source venv/bin/activate
python sast_scanner.py vuln_demo -o vuln_sast.json
python dast_scanner.py http://127.0.0.1:1234 --skip-verb-check -o vuln_dast.json
python main.py --name "cpp-httplib vuln_demo" --source vuln_demo \
    --url http://127.0.0.1:1234 --skip-verb-check --output vuln_report.html

# 7. Open the report
xdg-open vuln_report.html   # or just open it in your browser manually
```

If `g++` complains it can't find `httplib.h`, double-check the `-I` path
matches wherever you cloned cpp-httplib in step 2.

## Extending it

- Add more SAST rules in `sast_scanner.py`'s `_RULES` list (regex + CWE + fix).
- Add more DAST checks as functions in `dast_scanner.py` following the same
  `DastFinding(...)` pattern, then wire them into `run_dast()`.
- Both engines output plain JSON, so you can feed results into your own
  tooling instead of (or alongside) the HTML report.

## Verified against a real cpp-httplib demo

`vuln_demo/vuln_demo.cpp` is a small, intentionally-vulnerable server built
on cpp-httplib, used to verify this toolkit end-to-end. It was compiled, run,
and actually scanned (not just unit-tested) — the SAST engine correctly found
its unsafe `strcpy`, `system()` call, and hardcoded secret; the DAST engine
correctly found reflected XSS, error-based SQL injection, path traversal to
`/etc/passwd`, and an open redirect, each with a captured PoC request/response.
See `sample_report_vuln_demo.html` for the actual output.

**One real caveat found during testing**: minimal/embedded HTTP libraries
(cpp-httplib included) don't always implement every HTTP verb cleanly — one
of them stalled on an HTTP `TRACE` request in testing rather than returning
an error. `dast_scanner.py` now has a tightened timeout on that specific
check and a `--skip-verb-check` flag; pass it if a scan seems to stall.

## Known limitations

- SAST is lexical/regex-based, not full control/data-flow analysis — expect
  false positives/negatives; treat findings as leads to verify, not ground truth.
- DAST checks are parameter-based and only as good as the parameters they
  discover (`discover_candidate_params`); add known parameter names manually
  for deeper coverage of a given app.
- This is a teaching/portfolio project, not a replacement for mature,
  battle-tested tools (cppcheck/clang-tidy for SAST; ZAP/Burp for DAST) in a
  real security program.

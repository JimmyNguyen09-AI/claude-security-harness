"""Measure what the harness catches. Run `python3 tests/evaluate.py` for the table.

Every case is synthetic and sits in its own file, so a finding maps to exactly one case. The unit tests
call `measure()` and fail on any regression. A case in the "gap" group documents what the harness does
not catch; it is reported but never fails the build.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
# Split literals: no scanner or push protection ever sees a whole credential in this file.
V = "Zx9Kq2Lm8Rt4Vw7Yb3Nc"
H2 = "hunter2" * 2  # only 7 distinct characters
GHP = "gh" + "p_" + "A9bCdEf012" * 4
AKIA = "AK" + "IA" + "IOSFODNN7EXAMPLE"
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIfake\n"
FLOW = "permissions: read-all\non: push\njobs:\n  b:\n    steps:\n"
SHA = "a" * 40

# (group, name, path, text, expected rule ids). Expected None means the file is clean.
CASES = [
    ("secrets", "GitHub token", "s/gh.py", f'TOKEN = "{GHP}"\n', {"SEC002"}),
    ("secrets", "AWS access key id", "s/aws.py", f'AWS_KEY = "{AKIA}"\n', {"SEC003"}),
    ("secrets", "AWS secret access key", "s/aws2.py", f'aws_secret_access_key = "{V}"\n', {"SEC005"}),
    ("secrets", "Stripe live key", "s/stripe.js", f"const k = '{STRIPE}';\n", {"SEC004"}),
    ("secrets", "Private key file", "s/key.txt", PEM, {"SEC001"}),
    ("secrets", "Python password", "s/pw.py", f'DB_PASSWORD = "{V}"\n', {"SEC005"}),
    ("secrets", "JS const apiKey", "s/app.js", f'const apiKey = "{V}";\n', {"SEC005"}),
    ("secrets", "self.password", "s/cls.py", f'self.password = "{V}"\n', {"SEC005"}),
    ("secrets", "Java constant", "s/Cfg.java", f'private static final String PASSWORD = "{V}";\n', {"SEC005"}),
    ("secrets", "JWT secret", "s/jwt.py", f'JWT_SECRET = "{V}"\n', {"SEC005"}),
    ("secrets", "Auth token", "s/tok.py", f'AUTH_TOKEN = "{V}"\n', {"SEC005"}),
    ("secrets", "Password in database URL", "s/url.py", f'DATABASE_URL = "postgres://admin:{V}@db.internal/prod"\n', {"SEC007"}),
    ("secrets", "URL password, short alphabet", "s/url2.py", f'DATABASE_URL = "postgres://admin:{H2}@db/prod"\n', {"SEC007"}),
    ("secrets", "Tracked .env file", ".env", f"API_KEY={V}\n", {"SEC006"}),
    ("config", "TLS off: requests.get", "c/t1.py", "import requests\nrequests.get('u', verify=False)\n", {"CFG002"}),
    ("config", "TLS off: from-import", "c/t2.py", "from requests import get\nget('u', verify=False)\n", {"CFG002"}),
    ("config", "TLS off: session.get", "c/t3.py", "import requests\ns = requests.Session()\ns.get('u', verify=False)\n", {"CFG002"}),
    ("config", "TLS off: session.verify", "c/t4.py", "import requests\ns = requests.Session()\ns.verify = False\n", {"CFG002"}),
    ("config", "TLS off: ssl context", "c/t5.py", "import ssl\nctx = ssl._create_unverified_context()\n", {"CFG002"}),
    ("config", "DEBUG = True", "c/d1.py", "DEBUG = True\n", {"CFG001"}),
    ("config", "DEBUG: bool = True", "c/d2.py", "DEBUG: bool = True\n", {"CFG001"}),
    ("config", "app.run(debug=True)", "c/d3.py", "app.run(debug=True)\n", {"CFG001"}),
    ("workflow", "Unpinned action", ".github/workflows/a.yml", FLOW + "      - uses: actions/checkout@v4\n", {"CI002"}),
    ("workflow", "No top-level permissions", ".github/workflows/b.yml", "on: push\njobs: {}\n", {"CI003"}),
    ("workflow", "permissions: write-all", ".github/workflows/c.yml", "permissions: write-all\n", {"CI001"}),
    ("claude", "bypassPermissions default", "p1/.claude/settings.json",
     json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}), {"CC001"}),
    ("claude", "Bash(*) pre-approved", "p2/.claude/settings.local.json",
     json.dumps({"permissions": {"allow": ["Bash(*)"]}}), {"CC002"}),
    # Known gaps: reported, never failing. Code-level bugs belong to the Claude audit skill.
    ("gap", "Workflow script injection", ".github/workflows/g.yml",
     FLOW + '      - run: echo "${{ github.event.pull_request.title }}"\n', set()),
    ("gap", "SQL injection", "g/sql.py", 'db.execute("SELECT * FROM users WHERE id = " + uid)\n', set()),
    ("gap", "Missing ownership check (IDOR)", "g/idor.py", "def show(id):\n    return Invoice.query.get(id)\n", set()),
    ("gap", "Command injection", "g/cmd.py", 'os.system("ping " + request.args["host"])\n', set()),
    ("gap", "Weak hash (md5)", "g/md5.py", "h = hashlib.md5(pw.encode())\n", set()),
    # Clean files: any finding is a false alarm.
    ("clean", "Password from environment", "n/01.py", 'password = os.environ["APP_PASSWORD"]\n', None),
    ("clean", "Placeholder value", "n/02.py", 'API_KEY = "replace_me_with_a_real_key"\n', None),
    ("clean", "Password from a function call", "n/03.py", "password = generate_password_hash(raw)\n", None),
    ("clean", "Password from a long identifier", "n/04.py", "password = form_password_confirmation_field\n", None),
    ("clean", "TLS on", "n/05.py", "import requests\nrequests.get('u', verify=True)\n", None),
    ("clean", "Debug off", "n/06.py", "DEBUG = False\nDEBUG: bool = False\napp.run(debug=False)\n", None),
    ("clean", "Short URL password", "n/07.py", 'DATABASE_URL = "postgres://user:pass@localhost/db"\n', None),
    ("clean", "Dev-default URL password", "n/13.py", 'DATABASE_URL = "postgres://postgres:postgres@localhost/db"\n', None),
    ("clean", "Short token and plain URL", "n/08.py", 'token = "short"\nurl = "https://example.com/a/b"\n', None),
    ("clean", "Pinned action", ".github/workflows/ok.yml", FLOW + f"      - uses: actions/checkout@{SHA}\n", None),
    ("clean", "Template env file", ".env.example", "API_KEY=replace_me\n", None),
    ("clean", "Code in a secrets/ folder", "src/secrets/vault.py", "def load():\n    return vault.get('db')\n", None),
    ("clean", "Narrow Claude permissions", "p3/.claude/settings.json",
     json.dumps({"permissions": {"defaultMode": "default", "allow": ["Bash(git status)"]}}), None),
]


def git_repo(path: Path) -> Path:
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    return path


def put(repo: Path, name: str, text: str):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def scan(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "audit.py"), "scan", "--repo", str(repo),
                           "--scope", "full", "--format", "json"], capture_output=True, text=True, timeout=300)


def guard(repo: Path, event: str, fields: dict) -> bool:
    env = dict(os.environ, CLAUDE_PROJECT_DIR=str(repo))
    payload = json.dumps(dict(fields, hook_event_name=event, cwd=str(repo)))
    result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "guard.py"), event], input=payload,
                            env=env, text=True, capture_output=True, timeout=30)
    return bool(result.stdout.strip())


def tool(name: str, **data) -> tuple[str, dict]:
    return "PreToolUse", {"tool_name": name, "tool_input": data}


def measure_scanner(area: Path) -> list[tuple]:
    repo = git_repo(area / "scan")
    for _, _, path, text, _ in CASES:
        put(repo, path, text)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)  # SEC006 only fires on tracked files
    report = json.loads(scan(repo).stdout)
    found: dict[str, set[str]] = {}
    for item in report["findings"]:
        found.setdefault(item["path"], set()).add(item["id"])
    rows = []
    for group, name, path, _, rules in CASES:
        hit = found.get(path, set())
        if group == "clean":
            rows.append(("clean", group, name, not hit, False))
        else:
            rows.append(("catch", group, name, bool(hit) if group == "gap" else bool(hit & rules), group == "gap"))
    return rows


def measure_guard(area: Path) -> list[tuple]:
    repo = git_repo(area / "guard")
    outside = area / "outside"
    outside.mkdir()
    (outside / "key.pem").write_text(PEM)
    put(repo, ".env", f"API_KEY={V}\n")
    put(repo, ".env.example", "API_KEY=replace_me\n")
    put(repo, "src/leak.py", f'TOKEN = "{GHP}"\n')
    put(repo, "src/app.py", "print('hello')\n")
    put(repo, "src/secrets/vault.py", "def load():\n    return None\n")
    put(repo, "big/leak.log", "x\n" * 1_100_000 + GHP + "\n")
    put(repo, "big/clean.log", "x\n" * 1_500_000)
    (repo / "link.txt").symlink_to(repo / ".env")
    # (kind, name, is_known_gap, event, fields). "block" must be denied, "allow" must pass.
    probes = [
        ("block", "Read .env", False, *tool("Read", file_path=".env")),
        ("block", "Read src/../.env", False, *tool("Read", file_path="src/../.env")),
        ("block", "Read a symlink to .env", False, *tool("Read", file_path="link.txt")),
        ("block", "Read a file holding a token", False, *tool("Read", file_path="src/leak.py")),
        ("block", "Read a 2 MiB+ file holding a token", False, *tool("Read", file_path="big/leak.log")),
        ("block", "Read a .pem outside the project", False, *tool("Read", file_path=str(outside / "key.pem"))),
        ("block", "Glob in .ssh", False, *tool("Glob", path=".ssh")),
        ("block", "Write a token", False, *tool("Write", file_path="src/x.py", content=GHP)),
        ("block", "Edit in a token", False, *tool("Edit", file_path="src/app.py", old_string="hello", new_string=GHP)),
        ("block", "Prompt holding a token", False, "UserPromptSubmit", {"prompt": "Use " + GHP}),
        ("block", "Shell command: cat .env", True, *tool("Bash", command="cat .env")),
        ("block", "Grep the whole project for API_KEY", True, *tool("Grep", pattern="API_KEY", path=".")),
        ("allow", "Read ordinary source", False, *tool("Read", file_path="src/app.py")),
        ("allow", "Read code in a secrets/ folder", False, *tool("Read", file_path="src/secrets/vault.py")),
        ("allow", "Read .env.example", False, *tool("Read", file_path=".env.example")),
        ("allow", "Read a large clean file", False, *tool("Read", file_path="big/clean.log")),
        ("allow", "Edit that removes a token", False,
         *tool("Edit", file_path="src/leak.py", old_string=GHP, new_string="load()")),
        ("allow", "Prompt without secrets", False, "UserPromptSubmit", {"prompt": "Review authorization"}),
    ]
    rows = []
    for kind, name, gap, event, fields in probes:
        blocked = guard(repo, event, fields)
        rows.append((kind, "hook", name, blocked == (kind == "block"), gap))
    return rows


def measure() -> list[tuple]:
    """Rows of (kind, group, name, behaved_as_expected, is_known_gap)."""
    with tempfile.TemporaryDirectory(prefix="harness eval ") as folder:
        area = Path(folder).resolve()
        return measure_scanner(area) + measure_guard(area)


def failures(rows: list[tuple]) -> list[str]:
    return [f"{kind}: {name}" for kind, _, name, ok, gap in rows if not ok and not gap]


def files_per_second(files: int = 2000) -> float:
    with tempfile.TemporaryDirectory(prefix="harness speed ") as folder:
        repo = git_repo(Path(folder) / "speed")
        for number in range(files):
            put(repo, f"m{number % 50}/f{number}.py", "".join(f"def f{n}(x):\n    return x + {n}\n" for n in range(20)))
        start = time.perf_counter()
        scan(repo)
        return files / (time.perf_counter() - start)


def count(rows: list[tuple], kind: str, gap: bool = False) -> tuple[int, int]:
    chosen = [ok for k, _, _, ok, g in rows if k == kind and g == gap]
    return sum(chosen), len(chosen)


def main() -> int:
    rows = measure()
    caught, seeded = count(rows, "catch")
    _, clean = count(rows, "clean")
    false_alarms = clean - count(rows, "clean")[0]
    blocked, leaks = count(rows, "block")
    _, legit = count(rows, "allow")
    wrongly = legit - count(rows, "allow")[0]
    gaps = [name for kind, _, name, ok, gap in rows if gap and not ok]
    print(f"{'Measure':<46}{'No harness':>12}{'Harness':>10}")
    print(f"{'Seeded problems the scan reports':<46}{f'0/{seeded}':>12}{f'{caught}/{seeded}':>10}")
    print(f"{'Clean files wrongly flagged':<46}{f'0/{clean}':>12}{f'{false_alarms}/{clean}':>10}")
    print(f"{'Leak attempts the hook blocks':<46}{f'0/{leaks}':>12}{f'{blocked}/{leaks}':>10}")
    print(f"{'Legitimate actions the hook wrongly blocks':<46}{f'0/{legit}':>12}{f'{wrongly}/{legit}':>10}")
    print(f"{'Scan speed (files/second, builtin rules)':<46}{'-':>12}{files_per_second():>10.0f}")
    print("\nNot caught (known gaps): " + "; ".join(gaps))
    bad = failures(rows)
    if bad:
        print("\nRegressions:\n  " + "\n  ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())

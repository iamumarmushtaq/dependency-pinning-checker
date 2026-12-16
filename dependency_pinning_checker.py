"""dependency-pinning-checker: find unpinned dependencies, floating image tags and mutable action refs in a project folder."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

__version__ = "0.1.0"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", "vendor", "dist", "build",
             "site-packages", ".mypy_cache", ".pytest_cache"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$")
EXACT_SEMVER = re.compile(r"^[=v]?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")


class Report:
    def __init__(self, root: str) -> None:
        self.root = root
        self.findings: list[dict] = []
        self.files: list[str] = []

    def add(self, path: str, line: int, kind: str, spec: str, severity: str, message: str, fix: str) -> None:
        self.findings.append({"file": os.path.relpath(path, self.root),
                              "line": line, "kind": kind, "spec": spec.strip(), "severity": severity,
                              "message": message, "fix": fix})


def _read(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _has(folder: str, names: tuple[str, ...]) -> bool:
    return any(os.path.exists(os.path.join(folder, n)) for n in names)


# ---------------------------------------------------------------- Python

def classify_pep508(req: str) -> tuple[str, str] | None:
    """Return (problem, fix) for a PEP 508 requirement that is not pinned, or None when it is pinned."""
    req = req.split(";", 1)[0].strip()
    if " @ " in req or re.match(r"^[A-Za-z0-9._-]+\s*@\s*\S+://", req):
        name, _, url = req.partition("@")
        return classify_url(url.strip(), name.strip())
    m = PEP508_NAME.match(req)
    if not m:
        return None
    name, spec = m.group(1), m.group(3).replace(" ", "")
    if not spec:
        return ("no version at all; installs whatever is newest", f"pin it: {name}==<version>")
    specs = [s for s in spec.strip("()").split(",") if s]
    if len(specs) == 1 and (specs[0].startswith("===") or (specs[0].startswith("==") and "*" not in specs[0])):
        return None
    if any(s.startswith("==") and "*" in s for s in specs):
        return ("wildcard version matches many releases", f"pin an exact version: {name}==<version>")
    return ("version range, not a pin", f"pin it: {name}==<version> (pip-compile or pip freeze)")


def classify_url(url: str, name: str = "") -> tuple[str, str] | None:
    if url.startswith(("git+", "hg+", "svn+", "bzr+")):
        ref = url.split("#", 1)[0]
        ref = ref.rsplit("@", 1)[1] if "@" in ref.split("://", 1)[-1].split("/", 1)[-1] else ""
        if SHA40.match(ref):
            return None
        what = f"ref '{ref}'" if ref else "no ref"
        return (f"VCS install with {what}; it moves", "pin the full 40-character commit SHA after @")
    if url.startswith(("http://", "https://", "file:")):
        if re.search(r"#(sha256|sha384|sha512)=", url):
            return None
        return ("direct URL download without a hash", "add #sha256=<hash> or --hash, or publish it to an index")
    return None


def scan_requirements(path: str, rep: Report) -> None:
    lines = _read(path)
    logical: list[tuple[int, str]] = []
    buf, start = "", 0
    for no, raw in enumerate(lines, 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not buf:
            start = no
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            logical.append((start, buf.strip()))
        buf = ""
    pins = hashed = 0
    for no, line in logical:
        if line.startswith(("-r ", "-c ", "--requirement", "--constraint", "--index-url", "-i ", "--find-links",
                            "-f ", "--no-binary", "--only-binary", "--prefer-binary", "--require-hashes",
                            "--trusted-host", "--pre")):
            if line.startswith("--trusted-host"):
                rep.add(path, no, "pip", line, "medium", "--trusted-host turns off TLS checks for that host",
                        "serve the index over valid HTTPS and drop --trusted-host")
            continue
        if line.startswith("--extra-index-url"):
            rep.add(path, no, "pip", line, "medium", "extra index: a public package with the same name can win "
                    "(dependency confusion)", "use one --index-url that proxies both, or pin with --hash")
            continue
        if line.startswith(("-e ", "--editable")):
            target = line.split(None, 1)[1] if " " in line else ""
            problem = classify_url(target) if "://" in target or target.startswith(("git+", "hg+")) else None
            if problem:
                rep.add(path, no, "pip", line, "high", "editable " + problem[0], problem[1])
            else:
                rep.add(path, no, "pip", line, "info", "editable local path, not from an index", "fine for local "
                        "development; build a wheel for deployments")
            continue
        req, *opts = line.split(" --hash")
        req = req.strip()
        if opts:
            hashed += 1
        if req.startswith(("git+", "hg+", "svn+", "bzr+", "http://", "https://", "file:")):
            problem = classify_url(req)
        else:
            problem = classify_pep508(req)
        if problem:
            rep.add(path, no, "pip", req, "high", *problem)
        else:
            pins += 1
    if pins and not hashed:
        rep.add(path, 0, "pip", "", "low", "pins have no --hash, so a swapped file on the index is not caught",
                "pip-compile --generate-hashes, then pip install --require-hashes")


def _toml_arrays(lines: list[str]):
    """Yield (table, key, line, string) for string items of arrays and (table, key, line, value) for key = value."""
    table = ""
    in_array: tuple[str, int] | None = None
    for no, raw in enumerate(lines, 1):
        line = raw.split(" #", 1)[0].strip()
        if in_array:
            for s in re.findall(r'"([^"]*)"|\'([^\']*)\'', line):
                yield table, in_array[0], no, s[0] or s[1]
            if "]" in re.sub(r'"[^"]*"|\'[^\']*\'', "", line):
                in_array = None
            continue
        if line.startswith("[") and not line.startswith("[["):
            table = line.strip("[] ")
            continue
        m = re.match(r'^([A-Za-z0-9_.\-"]+)\s*=\s*(.*)$', line)
        if not m:
            continue
        key, value = m.group(1).strip('"'), m.group(2)
        if value.startswith("[") and "]" not in re.sub(r'"[^"]*"|\'[^\']*\'', "", value):
            in_array = (key, no)
            for s in re.findall(r'"([^"]*)"|\'([^\']*)\'', value):
                yield table, key, no, s[0] or s[1]
        elif value.startswith("["):
            for s in re.findall(r'"([^"]*)"|\'([^\']*)\'', value):
                yield table, key, no, s[0] or s[1]
        else:
            yield table, key, no, value


def _poetry_spec(value: str) -> tuple[str, str]:
    """Split a Poetry/Pipfile value into (version spec, vcs info)."""
    if value.startswith("{"):
        ver = re.search(r'version\s*=\s*"([^"]*)"', value)
        vcs = re.search(r'(git|path|url)\s*=\s*"([^"]*)"', value)
        ref = re.search(r'(rev|ref|tag|branch)\s*=\s*"([^"]*)"', value)
        info = ""
        if vcs:
            info = f"{vcs.group(1)}:{ref.group(1) + '=' + ref.group(2) if ref else ''}"
        return (ver.group(1) if ver else ""), info
    return value.strip().strip("\"'"), ""


def scan_pyproject(path: str, rep: Report) -> None:
    lines = _read(path)
    locked = _has(os.path.dirname(path), PY_LOCKS)
    lock_note = " (a lock file pins the installed version)" if locked else ""
    for table, key, no, value in _toml_arrays(lines):
        if (table == "project" and key == "dependencies") or table == "project.optional-dependencies":
            problem = classify_pep508(value)
            if problem:
                sev = "info" if locked else ("medium" if problem[0].startswith(("no version", "VCS")) else "low")
                rep.add(path, no, "pyproject", value, sev, problem[0] + lock_note,
                        "fine for a library; for an app commit a lock file (uv lock, pdm lock, poetry lock)")
        elif re.match(r"^tool\.poetry(\.group\.[^.]+)?\.(dev-)?dependencies$", table) and key != "python":
            spec, vcs = _poetry_spec(value)
            _poetry_like(path, rep, no, key, spec, vcs, locked, "pyproject")


def _poetry_like(path: str, rep: Report, no: int, name: str, spec: str, vcs: str, locked: bool, kind: str) -> None:
    lock_note = " (lock file pins it)" if locked else ""
    shown = f"{name} = {spec or vcs}"
    if vcs.startswith("path:"):
        rep.add(path, no, kind, shown, "info", "local path dependency", "fine for monorepos; not reproducible elsewhere")
        return
    if vcs:
        ref = vcs.split("=", 1)[1] if "=" in vcs else ""
        if not SHA40.match(ref):
            rep.add(path, no, kind, shown, "medium" if locked else "high", f"VCS dependency on '{ref or 'default branch'}'",
                    "use rev = \"<40-character commit SHA>\"")
        return
    if spec in ("", "*"):
        rep.add(path, no, kind, shown, "low" if locked else "high", "any version" + lock_note,
                f'pin it: {name} = "==<version>"')
    elif not re.match(r"^(==)?\d+(\.\d+)*$", spec):
        rep.add(path, no, kind, shown, "info" if locked else "medium", "version range" + lock_note,
                "commit the lock file and install from it")


def scan_pipfile(path: str, rep: Report) -> None:
    locked = _has(os.path.dirname(path), ("Pipfile.lock",))
    for table, key, no, value in _toml_arrays(_read(path)):
        if table in ("packages", "dev-packages"):
            spec, vcs = _poetry_spec(value)
            _poetry_like(path, rep, no, key, spec, vcs, locked, "pipfile")


# ---------------------------------------------------------------- npm

def classify_npm(spec: str) -> tuple[str, str, str] | None:
    """Return (category, problem, fix) or None when pinned. Categories: local, git, url, tag, range."""
    s = spec.strip()
    if s.startswith("npm:"):
        s = s.rsplit("@", 1)[1] if s.count("@") > (1 if s.startswith("npm:@") else 0) else ""
    if s.startswith(("file:", "link:", "workspace:", "portal:")):
        return ("local", "local reference, skipped", "fine inside a monorepo")
    if s.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):
        ref = s.split("#", 1)[1] if "#" in s else ""
        if SHA40.match(ref):
            return None
        return ("git", f"git dependency on {'#' + ref if ref else 'the default branch'}", "use #<40-character commit SHA>")
    if s.startswith(("http://", "https://")):
        return ("url", "tarball URL; contents can change", "publish it to a registry or vendor it with a checksum")
    if EXACT_SEMVER.match(s):
        return None
    if s in ("", "*", "latest", "next", "x", "X") or not re.search(r"\d", s):
        return ("tag", f"'{s or '(empty)'}' accepts any version", "pin an exact version, e.g. \"1.2.3\"")
    return ("range", f"range '{s}' floats to new releases", "pin the exact version (npm config set save-exact true)")


def scan_package_json(path: str, rep: Report) -> None:
    text = "\n".join(_read(path))
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        rep.add(path, 0, "npm", "", "info", "not valid JSON, skipped", "fix the JSON syntax")
        return
    locked = _has(os.path.dirname(path), NPM_LOCKS)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        sec_at = text.find(f'"{section}"')
        for name, spec in deps.items():
            m = re.compile(r'"' + re.escape(name) + r'"\s*:').search(text, max(sec_at, 0))
            no = text.count("\n", 0, m.start()) + 1 if m else 0
            result = classify_npm(str(spec))
            if not result:
                continue
            cat, problem, fix = result
            if cat == "local":
                sev = "info"
            elif cat in ("git", "tag"):
                sev = "medium" if locked else "high"
            elif cat == "url":
                sev = "medium"
            else:
                sev = "low" if locked else "high"
            note = " (lock file pins it)" if locked and cat in ("range", "tag", "git") else ""
            rep.add(path, no, "npm", f'"{name}": "{spec}"', sev, problem + note, fix)
    if not locked and any(isinstance(data.get(s), dict) and data.get(s) for s in ("dependencies", "devDependencies")):
        rep.add(path, 0, "npm", "", "medium", "no lock file next to package.json, so every install can resolve differently",
                "commit package-lock.json (or yarn.lock / pnpm-lock.yaml) and use npm ci")


# ---------------------------------------------------------------- containers

def classify_image(image: str) -> tuple[str, str, str] | None:
    """Return (severity, problem, fix) or None when pinned by digest."""
    if DIGEST.search(image):
        return None
    if "$" in image:
        return ("info", "image comes from a variable; check what it resolves to", "pin the default value by digest")
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return ("high", "no tag, so it means :latest", f"pin it: {image}:<version>@sha256:<digest>")
    tag = last.rsplit(":", 1)[1]
    if tag in ("latest", "stable", "edge", "nightly", "main", "master"):
        return ("high", f"':{tag}' changes all the time", f"pin a version tag plus @sha256:<digest>")
    return ("medium", "tag without a digest; tags can be re-pushed", f"pin it: {image}@sha256:<digest>")


def scan_dockerfile(path: str, rep: Report) -> None:
    stages: set[str] = set()
    for no, raw in enumerate(_read(path), 1):
        m = re.match(r"^\s*FROM\s+(.*)$", raw, re.I)
        if not m:
            continue
        parts = [p for p in m.group(1).split() if not p.startswith("--")]
        if not parts:
            continue
        image = parts[0]
        if len(parts) >= 3 and parts[1].lower() == "as":
            stages.add(parts[2].lower())
        if image.lower() == "scratch" or image.lower() in stages - ({parts[2].lower()} if len(parts) >= 3 else set()):
            continue
        result = classify_image(image)
        if result:
            rep.add(path, no, "docker", f"FROM {image}", *result)


def scan_compose(path: str, rep: Report) -> None:
    for no, raw in enumerate(_read(path), 1):
        m = re.match(r"^\s*image:\s*['\"]?([^'\"\s#]+)", raw)
        if m:
            result = classify_image(m.group(1))
            if result:
                rep.add(path, no, "compose", f"image: {m.group(1)}", *result)


# ---------------------------------------------------------------- GitHub Actions

def classify_uses(ref: str) -> tuple[str, str, str] | None:
    if ref.startswith("./"):
        return None
    if ref.startswith("docker://"):
        return classify_image(ref[len("docker://"):])
    if "@" not in ref:
        return ("high", "no ref at all", "add @<40-character commit SHA>")
    target, version = ref.rsplit("@", 1)
    if SHA40.match(version):
        return None
    if re.match(r"^v?\d+(\.\d+){0,2}$", version):
        return ("medium", f"tag '{version}' can be moved to other code",
                f"pin {target}@<commit SHA> # {version} (Dependabot keeps it updated)")
    return ("high", f"'{version}' looks like a branch; every run gets the latest commit",
            f"pin {target}@<40-character commit SHA>")


def scan_workflow(path: str, rep: Report) -> None:
    for no, raw in enumerate(_read(path), 1):
        m = re.match(r"^\s*(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)", raw)
        if m:
            result = classify_uses(m.group(1))
            if result:
                rep.add(path, no, "actions", f"uses: {m.group(1)}", *result)


# ---------------------------------------------------------------- Go and Ruby

def scan_gomod(path: str, rep: Report) -> None:
    in_block = False
    for no, raw in enumerate(_read(path), 1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("replace ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        body = line[len("replace "):] if line.startswith("replace ") else line if in_block else ""
        if "=>" in body:
            target = body.split("=>", 1)[1].strip()
            if target.startswith((".", "/")):
                rep.add(path, no, "gomod", f"replace {body}", "info", "replaced with a local path; other machines "
                        "cannot build it the same way", "remove it before release or point it at a tagged module")


def scan_gemfile(path: str, rep: Report) -> None:
    locked = _has(os.path.dirname(path), ("Gemfile.lock",))
    for no, raw in enumerate(_read(path), 1):
        m = re.match(r"""^\s*gem\s+['"]([^'"]+)['"]\s*(.*)$""", raw.split(" #", 1)[0])
        if not m:
            continue
        name, rest = m.groups()
        versions = re.findall(r"""^\s*,\s*['"]([^'"]+)['"]|,\s*['"]([^'"]+)['"]""", rest)
        versions = [a or b for a, b in versions]
        opts = dict(re.findall(r"(git|github|path|branch|tag|ref):\s*['\"]([^'\"]+)['\"]", rest))
        shown = f"gem '{name}'" + (", " + ", ".join(f"'{v}'" for v in versions) if versions else "")
        if "path" in opts:
            rep.add(path, no, "gem", shown, "info", "local path gem", "fine for development only")
        elif "git" in opts or "github" in opts:
            if not SHA40.match(opts.get("ref", "")):
                why = f"branch '{opts['branch']}'" if "branch" in opts else f"tag '{opts['tag']}'" if "tag" in opts else "the default branch"
                rep.add(path, no, "gem", shown, "medium" if locked else "high", f"git gem tracks {why}",
                        "add ref: '<40-character commit SHA>'")
        elif not versions:
            rep.add(path, no, "gem", shown, "low" if locked else "high",
                    "no version" + (" (Gemfile.lock pins it)" if locked else ""), f"add a version: gem '{name}', '~> x.y'")
        elif not any(re.match(r"^=?\s*\d+(\.\d+)*$", v) for v in versions) and not locked:
            rep.add(path, no, "gem", shown, "medium", "version range and no Gemfile.lock",
                    "commit Gemfile.lock and install with bundle install --deployment")


# ---------------------------------------------------------------- driver

def classify_file(name: str) -> str | None:
    low = name.lower()
    if re.match(r"^(.*requirements.*|constraints.*)\.(txt|in)$", low):
        return "requirements"
    if low == "pyproject.toml":
        return "pyproject"
    if name == "Pipfile":
        return "pipfile"
    if low == "package.json":
        return "package_json"
    if low in ("dockerfile", "containerfile") or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "dockerfile"
    if re.match(r"^(docker-)?compose(\.[\w-]+)?\.ya?ml$", low):
        return "compose"
    if low == "go.mod":
        return "gomod"
    if name == "Gemfile":
        return "gemfile"
    return None


SCANNERS = {"requirements": scan_requirements, "pyproject": scan_pyproject, "pipfile": scan_pipfile,
            "package_json": scan_package_json, "dockerfile": scan_dockerfile, "compose": scan_compose,
            "gomod": scan_gomod, "gemfile": scan_gemfile, "workflow": scan_workflow}


def scan(root: str, workflow_dirs: list[str] | None = None) -> Report:
    rep = Report(root)
    targets: list[tuple[str, str]] = []
    if os.path.isfile(root):
        kind = classify_file(os.path.basename(root))
        if kind is None and root.endswith((".yml", ".yaml")):
            kind = "workflow"
        if kind is None:
            raise OSError(f"don't know how to check {root}")
        rep.root = os.path.dirname(root) or "."
        targets.append((root, kind))
    else:
        if not os.path.isdir(root):
            raise OSError(f"{root}: no such file or directory")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for f in sorted(filenames):
                kind = classify_file(f)
                if kind:
                    targets.append((os.path.join(dirpath, f), kind))
        auto = os.path.join(root, ".github", "workflows")
        workflow_dirs = list(workflow_dirs or []) + ([auto] if os.path.isdir(auto) else [])
    for wd in workflow_dirs or []:
        if not os.path.isdir(wd):
            raise OSError(f"{wd}: workflow directory not found")
        for f in sorted(os.listdir(wd)):
            if f.endswith((".yml", ".yaml")):
                targets.append((os.path.join(wd, f), "workflow"))
    seen = set()
    for path, kind in targets:
        if os.path.abspath(path) in seen:
            continue
        seen.add(os.path.abspath(path))
        rep.files.append(os.path.relpath(path, rep.root))
        SCANNERS[kind](path, rep)
    rep.findings.sort(key=lambda f: (f["file"], f["line"], SEVERITY_ORDER[f["severity"]]))
    return rep


def to_dict(rep: Report) -> dict:
    counts = {s: sum(f["severity"] == s for f in rep.findings) for s in SEVERITY_ORDER}
    return {"root": rep.root, "files_scanned": rep.files, "counts": counts, "findings": rep.findings}


def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def render(rep: Report, min_severity: str = "info") -> str:
    limit = SEVERITY_ORDER[min_severity]
    shown = [f for f in rep.findings if SEVERITY_ORDER[f["severity"]] <= limit]
    counts = {s: sum(f["severity"] == s for f in rep.findings) for s in SEVERITY_ORDER}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "nothing to report"
    out = [f"{rep.root}: scanned {len(rep.files)} files, {len(rep.findings)} findings ({summary})"]
    clean = [f for f in rep.files if not any(x["file"] == f for x in rep.findings)]
    width = min(max([len(_short(f["spec"], 46)) for f in shown] + [10]), 46)
    current = None
    for f in shown:
        if f["file"] != current:
            current = f["file"]
            out += ["", current]
        where = f"L{f['line']}" if f["line"] else "file"
        spec = _short(f["spec"], 46) if f["spec"] else "-"
        out.append(f"  {where:<5} {f['severity']:<6} {spec:<{width}}  {f['message']}")
        out.append(f"  {'':<5} {'':<6} {'':<{width}}  fix: {f['fix']}")
    if clean:
        out += ["", "Fully pinned: " + ", ".join(clean)]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dependency-pinning-checker", description=__doc__)
    p.add_argument("path", nargs="?", default=".", help="project folder or a single manifest (default: .)")
    p.add_argument("--workflows", action="append", default=[], metavar="DIR",
                   help="extra folder of GitHub Actions workflow files (.github/workflows is scanned automatically)")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info",
                   help="hide findings below this level in the text report")
    p.add_argument("--json", action="store_true", help="print a JSON report")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        rep = scan(a.path, a.workflows)
    except OSError as exc:
        print(f"dependency-pinning-checker: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(to_dict(rep), indent=2) if a.json else render(rep, a.min_severity))
    return 1 if any(f["severity"] == "high" for f in rep.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

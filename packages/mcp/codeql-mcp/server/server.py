#!/usr/bin/env python3
"""Lightweight FastMCP server wrapping CodeQL 2.x with async jobs, submodule slicing, and taint-path analysis."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("CodeQL MCP")

CODEQL_HOME = Path(os.environ.get("CODEQL_HOME", "/home/feng/codeql-home")).expanduser()
CODEQL_BIN = os.environ.get("CODEQL_BIN", str(CODEQL_HOME / "codeql" / "codeql"))
CODEQL_REPO = os.environ.get("CODEQL_REPO", str(CODEQL_HOME / "codeql-repo"))

YASA_LANGUAGES = {"java", "go", "python", "javascript"}

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".c++": "cpp",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".java": "java",
    ".go": "go",
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

SKIP_DIRS = {
    ".git",
    ".yasa",
    ".codeql",
    ".audit-runs",
    "node_modules",
    "build",
    "dist",
    "out",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    "vendor",
    "third_party",
}

DEFAULT_MAX_CPP_FILES = 3000

DEFAULT_EXCLUDE_PATHS = [
    "test/",
    "tests/",
    "unittest/",
    "dbtests/",
    "mittest/",
    "resmoke/",
    "fuzz/",
    "benchmark/",
    "benchmarks/",
    "examples/",
    "third_party/",
    "deps/",
    "vendor/",
    "node_modules/",
]

_NOISE_FILE_RE = re.compile(r"(?:^|/)(?:tests?|unittest|dbtests|mittest|resmoke|fuzz|benchmarks?|examples|third_party|deps|vendor|node_modules)(?:/|$)|(?:_test|_bm|test_[^/]*)\.(?:c|cc|cpp|cxx|h|hpp)$", re.IGNORECASE)

BUILD_MARKERS = (
    "CMakeLists.txt",
    "Makefile",
    "makefile",
    "GNUmakefile",
    "configure",
    "meson.build",
    "compile_commands.json",
    "BUILD.bazel",
    "MODULE.bazel",
    "WORKSPACE.bazel",
    "SConstruct",
    "SConscript",
    "pom.xml",
    "build.gradle",
    "go.mod",
    "package.json",
    "pyproject.toml",
)

SOURCE_PRESETS_CPP: dict[str, str] = {
    "network": "^(recv|recvfrom|recvmsg|read|pread|SSL_read|BIO_read|evbuffer_remove|mg_read|asyncRead|readSome)$",
    "rpc_bson": "^(parse.*|decode.*|deserialize.*|validate.*|processMessage|handleMessage|extract.*|readHeader.*|decompress.*|bson_validate.*)$",
    "cli": "^(main|fgets|gets|scanf|fscanf|sscanf|getopt|getopt_long)$",
    "env": "^(getenv|secure_getenv)$",
    "file": "^(fread|fgets|read|pread|getline|getdelim)$",
}

SINK_PRESETS_CPP: dict[str, str] = {
    "command": "^(system|popen|execl|execlp|execle|execv|execvp|execvpe|execve|WinExec|ShellExecuteA|ShellExecuteW)$",
    "memory": "^(strcpy|strncpy|strcat|strncat|memcpy|memmove|bcopy|sprintf|vsprintf|gets)$",
    "overflow_alloc": "^(malloc|calloc|realloc|alloca|_alloca)$",
    "format": "^(printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|syslog)$",
    "path": "^(fopen|open|open64|openat|unlink|remove|rename|mkdir|rmdir|chmod|chown|stat|lstat)$",
}

BARRIER_PRESETS_CPP: dict[str, str] = {
    "bounds_assert": "^(SafeInt|min|clamp|validateLength|checkBounds|checkedCast|CheckedInt).*$",
}

CODEQL_PACK_BY_LANG: dict[str, tuple[str, str]] = {
    "cpp": ("codeql/cpp-all", "cpp"),
    "java": ("codeql/java-all", "java"),
    "go": ("codeql/go-all", "go"),
    "python": ("codeql/python-all", "python"),
    "javascript": ("codeql/javascript-all", "javascript"),
}

SUITE_MAP: dict[str, dict[str, str]] = {
    "cpp": {
        "security-extended": "cpp/ql/src/codeql-suites/cpp-security-extended.qls",
        "code-scanning": "cpp/ql/src/codeql-suites/cpp-code-scanning.qls",
        "security-and-quality": "cpp/ql/src/codeql-suites/cpp-security-and-quality.qls",
    },
    "java": {
        "security-extended": "java/ql/src/codeql-suites/java-security-extended.qls",
        "code-scanning": "java/ql/src/codeql-suites/java-code-scanning.qls",
        "security-and-quality": "java/ql/src/codeql-suites/java-security-and-quality.qls",
    },
    "go": {
        "security-extended": "go/ql/src/codeql-suites/go-security-extended.qls",
        "code-scanning": "go/ql/src/codeql-suites/go-code-scanning.qls",
        "security-and-quality": "go/ql/src/codeql-suites/go-security-and-quality.qls",
    },
    "python": {
        "security-extended": "python/ql/src/codeql-suites/python-security-extended.qls",
        "code-scanning": "python/ql/src/codeql-suites/python-code-scanning.qls",
        "security-and-quality": "python/ql/src/codeql-suites/python-security-and-quality.qls",
    },
    "javascript": {
        "security-extended": "javascript/ql/src/codeql-suites/javascript-security-extended.qls",
        "code-scanning": "javascript/ql/src/codeql-suites/javascript-code-scanning.qls",
        "security-and-quality": "javascript/ql/src/codeql-suites/javascript-security-and-quality.qls",
    },
}

_JOBS_LOCK = threading.Lock()
_ACTIVE_JOBS: dict[str, dict[str, Any]] = {}


def _ql_escape(value: str) -> str:
    """Escape a string literal for safe embedding inside double-quoted QL strings."""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _regex_literal(pattern: str, use_regex: bool) -> str:
    """Convert a user pattern into a safe QL regexMatch pattern."""
    if use_regex:
        return pattern
    return f"^{re.escape(pattern)}$"


def _slugify(value: str) -> str:
    """Normalize a subproject path into a filesystem-safe suffix."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip("/")).strip("-")
    return cleaned or "sub"


def _is_noise_file(rel_path: str) -> bool:
    """Return True when a repository-relative path points into tests, third-party deps, or build artifacts."""
    cleaned = rel_path.replace("\\", "/").lstrip("./")
    return bool(_NOISE_FILE_RE.search(cleaned))


def _submodule_priority(rel_str: str) -> tuple[int, str]:
    """Rank C/C++ submodules so transport/RPC/BSON/auth/crypto parsers come before tools/tests."""
    lower = rel_str.lower()
    if any(
        tok in lower
        for tok in (
            "unittest",
            "dbtests",
            "jstests",
            "resmoke",
            "tools",
            "installer",
            "tla_plus",
            "replay",
            "shell",
            "docs",
            "examples",
            "benchmark",
            "bazel",
            "buildscripts",
            "toolchains",
        )
    ):
        return (4, lower)
    if re.search(r"(?:^|/)(transport|rpc|network|net|protocol|bson|auth|security|crypto|parser|query|executor|server|s|db)(?:/|$)", lower):
        return (0, lower)
    if re.search(r"(?:^|/)(src|modules|pkg|engine|core)(?:/|$)", lower):
        return (1, lower)
    return (2, lower)


def _dir_walk_priority(name: str) -> tuple[int, str]:
    """Visit security-relevant and core source trees before auxiliary build, script, and test directories."""
    lower = name.lower()
    if lower in {"src", "source", "include", "mongo", "transport", "rpc", "network", "protocol", "bson", "auth", "security", "crypto", "core", "server", "modules", "pkg", "packages", "engine", "lib", "s"}:
        return (0, lower)
    if lower in {"bazel", "buildscripts", "evergreen", "debian", "distsrc", "site_scons", "jstests", "docs", "scripts", "test_vectors"}:
        return (3, lower)
    return (1, lower)


def _detect_languages(project_root: Path, max_files: int = 8000) -> dict[str, Any]:
    """Scan repository extensions, build markers, and prioritized candidate submodules."""
    counts: Counter[str] = Counter()
    submodules_set: set[str] = set()
    scanned = 0
    truncated = False
    root_depth = len(project_root.parts)
    noise_dirs = {
        "test",
        "tests",
        "unittest",
        "dbtests",
        "jstests",
        "resmoke",
        "fuzz",
        "benchmarks",
        "examples",
        "docs",
        "third_party",
        "vendor",
        "bazel",
        "buildscripts",
        "evergreen",
        "debian",
        "distsrc",
    }
    sub_markers = ("CMakeLists.txt", "Makefile", "makefile", "GNUmakefile", "meson.build", "compile_commands.json", "BUILD.bazel", "BUILD", "pom.xml", "build.gradle", "go.mod", "package.json", "pyproject.toml")

    for root, dirs, files in os.walk(project_root):
        rel = Path(root).relative_to(project_root)
        depth = len(Path(root).parts) - root_depth
        dirs[:] = sorted(
            (d for d in dirs if d not in SKIP_DIRS and d not in noise_dirs and not d.startswith(".")),
            key=_dir_walk_priority,
        )

        if 1 <= depth <= 4 and len(submodules_set) < 250:
            if not any(seg.lower() in noise_dirs for seg in rel.parts):
                if any((Path(root) / m).exists() for m in sub_markers):
                    submodules_set.add(rel.as_posix())

        for filename in files:
            ext = Path(filename).suffix.lower()
            lang = EXTENSION_LANGUAGE_MAP.get(ext)
            if lang:
                counts[lang] += 1
            scanned += 1
            if scanned >= max_files:
                truncated = True
                break
        if truncated:
            break

    submodules = sorted(submodules_set, key=_submodule_priority)[:25]
    build_hints = [m for m in BUILD_MARKERS if (project_root / m).exists()]
    total_code = sum(counts.values())
    primary = counts.most_common(1)[0][0] if counts else "unknown"
    cpp_count = counts.get("cpp", 0)
    cpp_ratio = (cpp_count / total_code) if total_code else 0.0

    if cpp_count > 0 and (primary == "cpp" or cpp_ratio >= 0.15):
        recommended = "codeql-mcp" if primary == "cpp" else "both (yasa-mcp + codeql-mcp)"
    elif primary in YASA_LANGUAGES:
        recommended = "yasa-mcp"
    else:
        recommended = "codeql-mcp"

    return {
        "primary_language": primary,
        "file_counts": dict(counts),
        "build_markers": build_hints,
        "submodules": submodules,
        "recommended_backend": recommended,
        "scan_truncated": truncated,
    }


def _db_subproject_prefix(project_root: Path, db_dir: Path, subproject_path: str = "") -> str:
    """Resolve the repository-relative prefix corresponding to db_dir's sourceLocationPrefix."""
    cleaned = subproject_path.replace("\\", "/").strip().strip("/")
    if cleaned and cleaned != ".":
        return cleaned
    meta_file = db_dir / ".mcp-meta.json"
    if meta_file.is_file():
        try:
            saved = json.loads(meta_file.read_text(encoding="utf-8", errors="ignore"))
            sub = str(saved.get("subproject_path", "")).replace("\\", "/").strip().strip("/")
            if sub and sub != ".":
                return sub
        except Exception:
            pass
    db_meta = _read_db_metadata(db_dir)
    src_prefix = db_meta.get("sourceLocationPrefix", "")
    if src_prefix:
        try:
            rel = Path(src_prefix).resolve().relative_to(project_root.resolve()).as_posix()
            return "" if rel == "." else rel.strip("/")
        except ValueError:
            pass
    return ""


def _normalize_repo_rel_path(raw_path: str, project_root: Path, prefix: str) -> str:
    """Convert a slice-relative, ../sibling, or repo-absolute CodeQL path into a repo-relative path."""
    raw = str(raw_path or "").replace("\\", "/").strip()
    if not raw:
        return ""
    root_posix = project_root.resolve().as_posix().rstrip("/")
    if raw.startswith(f"{root_posix}/"):
        return raw[len(root_posix) + 1 :]
    if raw.startswith("/"):
        try:
            return Path(raw).resolve().relative_to(project_root.resolve()).as_posix()
        except ValueError:
            return raw
    cleaned = raw.lstrip("./")
    if prefix:
        base_dir = (project_root / prefix).resolve()
        if cleaned.startswith("../"):
            try:
                return (base_dir / cleaned).resolve().relative_to(project_root.resolve()).as_posix()
            except ValueError:
                return cleaned
        if cleaned != prefix and not cleaned.startswith(f"{prefix}/"):
            return f"{prefix}/{cleaned}"
    return cleaned


def _count_skipped_traps(db_dir: Path) -> int:
    """Count TRAP import skips in database-create logs to detect incomplete none-build extraction."""
    log_dir = db_dir / "log"
    if not log_dir.is_dir():
        return 0
    logs = sorted(log_dir.glob("database-create-*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not logs:
        return 0
    txt = logs[0].read_text(encoding="utf-8", errors="ignore")
    return txt.count("Skipping import of TRAP files")


def _detect_none_build(db_dir: Path) -> bool:
    """Return True if database-create logs indicate --build-mode=none extraction."""
    log_dir = db_dir / "log"
    if not log_dir.is_dir():
        return False
    logs = sorted(log_dir.glob("database-create-*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not logs:
        return False
    head = logs[0].read_text(encoding="utf-8", errors="ignore")[:8192]
    return "--build-mode=none" in head or "build-mode=none" in head


def _get_db_meta(project_root: Path, db_dir: Path, subproject_path: str = "") -> dict[str, Any]:
    """Read or infer DB build mode, prefix, and extraction completeness metadata."""
    meta_file = db_dir / ".mcp-meta.json"
    saved: dict[str, Any] = {}
    if meta_file.is_file():
        try:
            saved = json.loads(meta_file.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            saved = {}
    prefix = _db_subproject_prefix(project_root, db_dir, subproject_path)
    build_mode = str(saved.get("build_mode", "")) or ("none" if _detect_none_build(db_dir) else "unknown")
    skipped_traps = saved.get("skipped_trap_count")
    if not isinstance(skipped_traps, int):
        skipped_traps = _count_skipped_traps(db_dir)
    note = ""
    if build_mode == "none" or skipped_traps > 0:
        note = (
            f"Database extracted with build_mode='{build_mode}' (skipped_trap_count={skipped_traps}). "
            "Missing Bazel/IDL generated headers or templates can omit AST edges; do NOT treat 0 hits as dead code—verify with grep and targeted read."
        )
    return {
        "subproject_path": prefix,
        "build_mode": build_mode,
        "skipped_trap_count": skipped_traps,
        "incomplete_warning": note,
    }


def _save_db_meta(db_dir: Path, build_mode: str, subproject_path: str, skipped_traps: int) -> None:
    """Persist lightweight extraction metadata inside db_dir/.mcp-meta.json."""
    try:
        (db_dir / ".mcp-meta.json").write_text(
            json.dumps(
                {
                    "build_mode": build_mode,
                    "subproject_path": subproject_path.replace("\\", "/").strip().strip("/"),
                    "skipped_trap_count": skipped_traps,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
    except Exception:
        pass


def _read_db_metadata(db_dir: Path) -> dict[str, str]:
    """Read primaryLanguage and sourceLocationPrefix from codeql-database.yml."""
    meta_file = db_dir / "codeql-database.yml"
    if not meta_file.exists():
        return {}
    meta: dict[str, str] = {}
    for line in meta_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        if ":" in line and not line.startswith(" ") and not line.startswith("-"):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta


def _is_valid_codeql_db(db_dir: Path, language: str = "") -> bool:
    """Return True when db_dir has both codeql-database.yml and an extracted db-<lang> dataset."""
    if not (db_dir / "codeql-database.yml").is_file():
        return False
    if language:
        return (db_dir / f"db-{language}").is_dir()
    meta = _read_db_metadata(db_dir)
    primary = meta.get("primaryLanguage", "")
    if primary and (db_dir / f"db-{primary}").is_dir():
        return True
    return any(p.is_dir() and p.name.startswith("db-") for p in db_dir.iterdir())


def _resolve_db(project_path: str, db_path: str = "", language: str = "", subproject_path: str = "") -> tuple[Path, str]:
    """Locate an existing CodeQL database directory and return (db_dir, language)."""
    project_root = Path(project_path).expanduser().resolve()
    if db_path:
        candidate = Path(db_path).expanduser().resolve()
        if not _is_valid_codeql_db(candidate, language):
            raise FileNotFoundError(f"CodeQL database not found or incomplete at {candidate}")
        meta = _read_db_metadata(candidate)
        lang = language or meta.get("primaryLanguage", "cpp")
        return candidate, lang

    cql_dir = project_root / ".codeql"
    if subproject_path:
        slug = _slugify(subproject_path)
        if language:
            candidate = cql_dir / f"db-{language}-{slug}"
            if _is_valid_codeql_db(candidate, language):
                meta = _read_db_metadata(candidate)
                return candidate, meta.get("primaryLanguage", language)
        if cql_dir.exists():
            for child in sorted(cql_dir.iterdir()):
                if child.is_dir() and child.name.endswith(f"-{slug}") and _is_valid_codeql_db(child, language):
                    meta = _read_db_metadata(child)
                    return child, meta.get("primaryLanguage", language or "cpp")

    if language:
        candidate = cql_dir / f"db-{language}"
        if _is_valid_codeql_db(candidate, language):
            meta = _read_db_metadata(candidate)
            return candidate, meta.get("primaryLanguage", language)

    if cql_dir.exists():
        for child in sorted(cql_dir.iterdir()):
            if child.is_dir() and not child.name.startswith(".") and _is_valid_codeql_db(child):
                meta = _read_db_metadata(child)
                return child, meta.get("primaryLanguage", "cpp")

    raise FileNotFoundError(
        f"No initialized CodeQL database found under {cql_dir}. Call codeql_init_db first."
    )


def _read_host_memory_mb() -> int:
    """Return total Linux host memory in MiB from /proc/meminfo, or 0 if unavailable."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return 0
    for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return 0


def _effective_codeql_resources(ram_mb: int = 0, threads: int = 0) -> tuple[int, int]:
    """Compute safe (--ram, --threads) defaults to prevent CodeQL JVM OOM on 8-16 GiB hosts."""
    total_mb = _read_host_memory_mb()
    cpus = os.cpu_count() or 4
    eff_ram = int(ram_mb)
    if eff_ram <= 0 and total_mb > 0:
        eff_ram = max(2048, min(8192, int(total_mb * 0.52)))
    eff_threads = int(threads)
    if eff_threads <= 0:
        if total_mb > 0 and total_mb <= 16384:
            eff_threads = min(cpus, 4)
        else:
            eff_threads = min(cpus, 8)
    return eff_ram, max(1, eff_threads)


@contextmanager
def _db_analysis_lock(db_dir: Path) -> Iterator[None]:
    """Serialize CodeQL queries/scans per database to prevent IMB cache lock collisions."""
    db_dir.mkdir(parents=True, exist_ok=True)
    lock_path = db_dir / ".mcp-analysis.lock"
    fp = lock_path.open("a+", encoding="utf-8")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            fp.close()


def _run_codeql(args: list[str], cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    """Execute CodeQL CLI synchronously with bounded timeout."""
    if not Path(CODEQL_BIN).exists():
        raise FileNotFoundError(f"CodeQL CLI binary not found at {CODEQL_BIN}")
    return subprocess.run(
        [CODEQL_BIN, *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _job_files(project_root: Path, job_id: str) -> tuple[Path, Path]:
    """Return (status_json_path, log_path) for an async CodeQL job."""
    jobs_dir = project_root / ".codeql" / ".jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    return jobs_dir / f"{job_id}.json", jobs_dir / f"{job_id}.log"


def _write_job_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _prune_superseded_failed_jobs(project_root: Path, kind: str, subproject_path: str = "", suite: str = "") -> None:
    """Remove stale failed .jobs records matching the same (kind, subproject_path, suite) or legacy unlabelled failures."""
    jobs_dir = project_root / ".codeql" / ".jobs"
    if not jobs_dir.is_dir():
        return
    sub_norm = subproject_path.replace("\\", "/").strip().strip("/")
    for jp in jobs_dir.glob(f"{kind}-*.json"):
        try:
            data = json.loads(jp.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if data.get("status") != "failed":
            continue
        j_sub = str(data.get("subproject_path", "")).replace("\\", "/").strip().strip("/")
        j_suite = str(data.get("suite", ""))
        # Prune legacy unlabelled failed jobs (pre-metadata) or matching slice+suite retries.
        legacy_unlabelled = "suite" not in data and "subproject_path" not in data
        if legacy_unlabelled or (j_sub == sub_norm and (not suite or not j_suite or j_suite == suite)):
            jp.unlink(missing_ok=True)
            lp = jp.with_suffix(".log")
            lp.unlink(missing_ok=True)


def _launch_async_codeql_job(
    project_root: Path,
    kind: str,
    cmd_args: list[str],
    cwd: Path,
    wait_seconds: int,
    on_complete: Any,
    lock_dir: Path | None = None,
    meta: dict[str, Any] | None = None,
) -> str:
    """Launch CodeQL in a background process group; wait up to wait_seconds before returning job handle."""
    if not Path(CODEQL_BIN).exists():
        return json.dumps({"status": "error", "error": f"CodeQL CLI binary not found at {CODEQL_BIN}"}, ensure_ascii=False)

    job_id = f"{kind}-{uuid.uuid4().hex[:10]}"
    status_path, log_path = _job_files(project_root, job_id)
    started_at = time.time()
    t0 = time.monotonic()
    extra_meta = {k: v for k, v in (meta or {}).items() if v is not None}

    initial_state = {
        "job_id": job_id,
        "kind": kind,
        "status": "running",
        "project_path": str(project_root),
        "log_file": str(log_path),
        "started_at": started_at,
        **extra_meta,
    }
    _write_job_json(status_path, initial_state)

    done_event = threading.Event()
    result_holder: dict[str, Any] = {}

    def _run_subprocess() -> tuple[int, float, str]:
        with log_path.open("w", encoding="utf-8", errors="replace") as log_fp:
            proc = subprocess.Popen(
                [CODEQL_BIN, *cmd_args],
                cwd=str(cwd),
                stdout=log_fp,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            with _JOBS_LOCK:
                _ACTIVE_JOBS[job_id] = {"proc": proc, "status_path": status_path, "log_path": log_path}
            _write_job_json(status_path, {**initial_state, "pid": proc.pid})
            rc = proc.wait()
        elapsed = round(time.monotonic() - t0, 2)
        log_tail = ""
        if log_path.exists():
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            log_tail = "\n".join(lines[-25:])
        return rc, elapsed, log_tail

    def _waiter() -> None:
        if lock_dir is not None:
            with _db_analysis_lock(lock_dir):
                rc, elapsed, log_tail = _run_subprocess()
        else:
            rc, elapsed, log_tail = _run_subprocess()
        final_payload = on_complete(rc, elapsed, log_tail)
        record = {
            "job_id": job_id,
            "kind": kind,
            "status": "completed" if final_payload.get("status") != "error" else "failed",
            "returncode": rc,
            "duration_sec": elapsed,
            "log_file": str(log_path),
            **extra_meta,
            "result": final_payload,
        }
        _write_job_json(status_path, record)
        result_holder["payload"] = final_payload
        with _JOBS_LOCK:
            _ACTIVE_JOBS.pop(job_id, None)
        done_event.set()

    t = threading.Thread(target=_waiter, daemon=True)
    t.start()

    if wait_seconds > 0 and done_event.wait(timeout=wait_seconds):
        return json.dumps(result_holder["payload"], ensure_ascii=False)

    with _JOBS_LOCK:
        entry = _ACTIVE_JOBS.get(job_id)
        pid = entry["proc"].pid if entry else None
    return json.dumps(
        {
            "status": "running",
            "job_id": job_id,
            "kind": kind,
            **({"pid": pid} if pid is not None else {}),
            "log_file": str(log_path),
            "advice": "Job is running in the background. Poll with codeql_job_status(project_path, job_id) or cancel with codeql_job_cancel(project_path, job_id).",
        },
        ensure_ascii=False,
    )


def _ensure_query_pack(db_dir: Path, language: str) -> Path:
    """Ensure a query-pack directory exists inside <db_dir>/.mcp-queries/<lang>."""
    if language not in CODEQL_PACK_BY_LANG:
        raise ValueError(f"Unsupported CodeQL query language: {language}")
    pack_dep, _ = CODEQL_PACK_BY_LANG[language]
    qpack_dir = db_dir / ".mcp-queries" / language
    qpack_dir.mkdir(parents=True, exist_ok=True)
    qlpack_yml = qpack_dir / "qlpack.yml"
    expected = f'name: local/{language}-mcp-queries\nversion: 0.0.1\ndependencies:\n  {pack_dep}: "*"\n'
    if not qlpack_yml.exists() or qlpack_yml.read_text(encoding="utf-8") != expected:
        qlpack_yml.write_text(expected, encoding="utf-8")
    return qpack_dir


def _run_bqrs_query(db_dir: Path, language: str, query_name: str, ql_source: str, timeout: int = 180) -> dict[str, Any]:
    """Compile/evaluate a QL query and decode its BQRS #select table as JSON."""
    qpack_dir = _ensure_query_pack(db_dir, language)
    qhash = hashlib.sha256(ql_source.encode("utf-8")).hexdigest()[:12]
    ql_file = qpack_dir / f"{query_name}_{qhash}.ql"
    bqrs_file = qpack_dir / f"{query_name}_{qhash}.bqrs"
    if not ql_file.exists():
        ql_file.write_text(ql_source, encoding="utf-8")

    eff_ram, eff_threads = _effective_codeql_resources()
    query_cmd = [
        "query",
        "run",
        f"--threads={eff_threads}",
        f"--database={db_dir}",
        f"--search-path={CODEQL_REPO}",
        f"--output={bqrs_file}",
    ]
    if eff_ram > 0:
        query_cmd.append(f"--ram={eff_ram}")
    query_cmd.append(str(ql_file))

    with _db_analysis_lock(db_dir):
        r = _run_codeql(query_cmd, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"CodeQL query failed (rc={r.returncode}): {r.stderr[-1000:]}")

    dec = _run_codeql(["bqrs", "decode", "--format=json", str(bqrs_file)], timeout=60)
    if dec.returncode != 0:
        raise RuntimeError(f"CodeQL bqrs decode failed (rc={dec.returncode}): {dec.stderr[-500:]}")
    return json.loads(dec.stdout)


def _decode_tuples(decoded: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert CodeQL BQRS JSON #select columns/tuples into a list of dicts."""
    select = decoded.get("#select", {})
    cols = [c.get("name", f"col_{i}") for i, c in enumerate(select.get("columns", []))]
    rows: list[dict[str, Any]] = []
    for tup in select.get("tuples", []):
        row = {}
        for i, val in enumerate(tup):
            key = cols[i] if i < len(cols) else f"col_{i}"
            row[key] = val.get("label") if isinstance(val, dict) and "label" in val else val
        rows.append(row)
    return rows


def _auto_cpp_build_command(source_root: Path) -> str:
    """Pick a reasonable non-interactive C/C++ build command hint when none is supplied."""
    if (source_root / "CMakeLists.txt").exists():
        bdir = ".codeql/cmake-build"
        return f"cmake -B {bdir} -DCMAKE_BUILD_TYPE=Release && cmake --build {bdir} -j$(nproc)"
    if (source_root / "Makefile").exists() or (source_root / "makefile").exists() or (source_root / "GNUmakefile").exists():
        # Force make to rebuild existing .o targets so CodeQL captures all C/C++ translation units.
        return "make -B -j$(nproc)"
    return ""


@mcp.tool()
def codeql_job_status(project_path: str, job_id: str, tail_lines: int = 20) -> str:
    """Check the status and recent log lines of a background CodeQL job (init_db or scan).

    Args:
        project_path: Absolute path to the repository root.
        job_id: Job ID returned by codeql_init_db or codeql_scan when status was 'running'.
        tail_lines: Number of trailing log lines to include while running.
    """
    project_root = Path(project_path).expanduser().resolve()
    status_path, log_path = _job_files(project_root, job_id)
    if not status_path.exists():
        return json.dumps({"status": "error", "error": f"Unknown job_id: {job_id}"}, ensure_ascii=False)

    data = json.loads(status_path.read_text(encoding="utf-8"))
    if data.get("status") in {"completed", "failed"} and "result" in data:
        return json.dumps(data["result"], ensure_ascii=False)

    tail = ""
    if log_path.exists() and tail_lines > 0:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = "\n".join(lines[-tail_lines:])

    return json.dumps(
        {
            "status": data.get("status", "running"),
            "job_id": job_id,
            "kind": data.get("kind"),
            "elapsed_sec": round(time.time() - float(data.get("started_at", time.time())), 1),
            "log_tail": tail,
        },
        ensure_ascii=False,
    )


@mcp.tool()
def codeql_job_cancel(project_path: str, job_id: str) -> str:
    """Cancel a running background CodeQL job and terminate its process group.

    Args:
        project_path: Absolute path to the repository root.
        job_id: Job ID returned by codeql_init_db or codeql_scan.
    """
    project_root = Path(project_path).expanduser().resolve()
    status_path, _ = _job_files(project_root, job_id)
    with _JOBS_LOCK:
        entry = _ACTIVE_JOBS.get(job_id)

    if not entry:
        return json.dumps({"status": "not_running", "job_id": job_id}, ensure_ascii=False)

    proc: subprocess.Popen[str] = entry["proc"]
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    if status_path.exists():
        data = json.loads(status_path.read_text(encoding="utf-8"))
        data["status"] = "cancelled"
        _write_job_json(status_path, data)
    return json.dumps({"status": "cancelled", "job_id": job_id}, ensure_ascii=False)


@mcp.tool()
def codeql_init_db(
    project_path: str,
    language: str = "auto",
    subproject_path: str = "",
    build_command: str = "",
    build_mode: str = "auto",
    db_path: str = "",
    overwrite: bool = False,
    force: bool = False,
    max_files: int = DEFAULT_MAX_CPP_FILES,
    ram_mb: int = 0,
    threads: int = 0,
    wait_seconds: int = 45,
) -> str:
    """Initialize or reuse a CodeQL database, with language routing, Bazel/no-build fallback (--build-mode=none), submodule slicing, and async job fallback.

    Args:
        project_path: Absolute path to the repository root.
        language: Target language ('auto', 'cpp', 'java', 'go', 'python', 'javascript').
        subproject_path: Optional relative submodule directory (e.g. 'src/mongo/transport') to slice large repositories.
        build_command: Optional shell build command for compiled languages (e.g. 'make -j4').
        build_mode: Extraction mode ('auto', 'autobuild', 'none', 'explicit'). In 'auto', C/C++ repos without CMake/Makefile or sliced subprojects fall back to --build-mode=none automatically.
        db_path: Optional custom database path; defaults to '<project>/.codeql/db-<lang>[-<subproject>]'.
        overwrite: Rebuild database even if an existing valid database is found.
        force: Force full-repo CodeQL database creation (bypasses YASA language routing and large C++ slicing gate).
        max_files: Maximum C/C++ files before requiring subproject_path or force=True (default 3000).
        ram_mb: Optional CodeQL memory limit in MB (--ram; 0 auto-sizes safely from host memory).
        threads: CodeQL worker threads (--threads; 0 picks a safe concurrency cap for host memory).
        wait_seconds: Seconds to wait synchronously before returning an async job_id (0 returns immediately).
    """
    project_root = Path(project_path).expanduser().resolve()
    if not project_root.is_dir():
        return json.dumps({"status": "error", "error": f"Project directory does not exist: {project_root}"}, ensure_ascii=False)

    source_root = (project_root / subproject_path).resolve() if subproject_path else project_root
    if not source_root.is_dir():
        return json.dumps({"status": "error", "error": f"Subproject directory does not exist: {source_root}"}, ensure_ascii=False)

    detection = _detect_languages(source_root)
    chosen_lang = detection["primary_language"] if language == "auto" else language.lower()
    if chosen_lang in {"c", "c++"}:
        chosen_lang = "cpp"
    elif chosen_lang in {"ts", "typescript"}:
        chosen_lang = "javascript"

    if chosen_lang not in CODEQL_PACK_BY_LANG:
        return json.dumps(
            {
                "status": "error",
                "error": f"Unsupported or undetected language '{chosen_lang}'. Detected counts: {detection['file_counts']}",
                "detection": detection,
            },
            ensure_ascii=False,
        )

    if language == "auto" and not force and chosen_lang in YASA_LANGUAGES and detection["file_counts"].get("cpp", 0) == 0:
        return json.dumps(
            {
                "status": "recommend_yasa",
                "message": f"Target primary language is '{chosen_lang}', which yasa-mcp natively supports. Prefer mcp__yasa__* for fast symbol/callgraph navigation, or call codeql_init_db with force=true to build a CodeQL DB for deep security scanning.",
                "language": chosen_lang,
                "detection": detection,
            },
            ensure_ascii=False,
        )

    if db_path:
        target_db = Path(db_path).expanduser().resolve()
    elif subproject_path:
        target_db = project_root / ".codeql" / f"db-{chosen_lang}-{_slugify(subproject_path)}"
    else:
        target_db = project_root / ".codeql" / f"db-{chosen_lang}"

    if _is_valid_codeql_db(target_db, chosen_lang) and not overwrite:
        db_meta = _get_db_meta(project_root, target_db, subproject_path)
        return json.dumps(
            {
                "status": "ready",
                "reused": True,
                "db_path": str(target_db),
                "language": chosen_lang,
                "subproject_path": db_meta["subproject_path"],
                "build_mode": db_meta["build_mode"],
                "skipped_trap_count": db_meta["skipped_trap_count"],
                **({"extraction_warning": db_meta["incomplete_warning"]} if db_meta["incomplete_warning"] else {}),
                "recommended_backend": detection["recommended_backend"],
                "detection": detection,
            },
            ensure_ascii=False,
        )

    cpp_count = detection["file_counts"].get("cpp", 0)
    if (
        chosen_lang == "cpp"
        and not subproject_path.strip()
        and not force
        and not build_command.strip()
        and max_files > 0
        and (cpp_count > max_files or detection.get("scan_truncated"))
        and detection["submodules"]
    ):
        return json.dumps(
            {
                "status": "needs_slicing",
                "project_path": str(project_root),
                "language": chosen_lang,
                "cpp_file_count": cpp_count,
                "max_files_threshold": max_files,
                "scan_truncated": bool(detection.get("scan_truncated")),
                "build_markers": detection["build_markers"],
                "recommended_subprojects": detection["submodules"][:15],
                "advice": "Large C/C++ repository exceeds safe un-sliced threshold (often causing slow extraction over third_party). Retry codeql_init_db with subproject_path (e.g. from recommended_subprojects) or call codeql_audit_bootstrap(subproject_paths=[...]), or pass force=true.",
            },
            ensure_ascii=False,
        )

    if target_db.exists() and not overwrite:
        shutil.rmtree(target_db, ignore_errors=True)

    target_db.parent.mkdir(parents=True, exist_ok=True)
    eff_ram, eff_threads = _effective_codeql_resources(ram_mb, threads)
    cmd = [
        "database",
        "create",
        str(target_db),
        f"--language={chosen_lang}",
        f"--source-root={source_root}",
        f"--threads={eff_threads}",
    ]
    if eff_ram > 0:
        cmd.append(f"--ram={eff_ram}")
    if overwrite:
        cmd.append("--overwrite")

    effective_build = build_command.strip()
    requested_mode = build_mode.strip().lower() or "auto"
    effective_mode = "explicit" if effective_build else requested_mode
    if not effective_build and chosen_lang == "cpp":
        if requested_mode == "none":
            effective_mode = "none"
        elif requested_mode == "auto":
            inferred = _auto_cpp_build_command(source_root)
            if inferred:
                effective_build = inferred
                effective_mode = "inferred"
            else:
                effective_mode = "none"

    if effective_build:
        cmd.append(f"--command={effective_build}")
    elif effective_mode == "none":
        cmd.append("--build-mode=none")

    def _finish(rc: int, elapsed: float, log_tail: str) -> dict[str, Any]:
        if rc != 0:
            if target_db.exists() and not _is_valid_codeql_db(target_db, chosen_lang):
                shutil.rmtree(target_db, ignore_errors=True)
            return {
                "status": "error",
                "language": chosen_lang,
                "subproject_path": subproject_path,
                "build_mode": effective_mode,
                "build_command": effective_build,
                "duration_sec": elapsed,
                "error": log_tail[-2000:],
                "submodules": detection["submodules"],
                "advice": "If full-repo build failed on a large repository, pick a submodule from 'submodules' via subproject_path (using build_mode='none' or explicit build_command).",
            }
        if not _is_valid_codeql_db(target_db, chosen_lang):
            shutil.rmtree(target_db, ignore_errors=True)
            return {
                "status": "error",
                "language": chosen_lang,
                "subproject_path": subproject_path,
                "build_mode": effective_mode,
                "build_command": effective_build,
                "duration_sec": elapsed,
                "error": f"CodeQL database created without extracted source data (db-{chosen_lang} missing). Log tail:\n{log_tail[-1500:]}",
                "submodules": detection["submodules"],
                "advice": "Pass build_mode='none' or an explicit clean build_command (e.g. 'make clean && make -j$(nproc)') so translation units are captured.",
            }
        skipped_traps = _count_skipped_traps(target_db)
        _save_db_meta(target_db, effective_mode, subproject_path, skipped_traps)
        _prune_superseded_failed_jobs(project_root, "init_db", subproject_path)
        db_meta = _get_db_meta(project_root, target_db, subproject_path)
        return {
            "status": "ready",
            "reused": False,
            "db_path": str(target_db),
            "language": chosen_lang,
            "subproject_path": db_meta["subproject_path"],
            "build_mode": effective_mode,
            "build_command": effective_build,
            "skipped_trap_count": skipped_traps,
            **({"extraction_warning": db_meta["incomplete_warning"]} if db_meta["incomplete_warning"] else {}),
            "duration_sec": elapsed,
            "recommended_backend": detection["recommended_backend"],
            "detection": detection,
        }

    _prune_superseded_failed_jobs(project_root, "init_db", subproject_path)
    return _launch_async_codeql_job(
        project_root=project_root,
        kind="init_db",
        cmd_args=cmd,
        cwd=source_root,
        wait_seconds=wait_seconds,
        on_complete=_finish,
        meta={
            "subproject_path": subproject_path.replace("\\", "/").strip().strip("/"),
            "build_mode": effective_mode,
            "ram_mb": eff_ram,
            "threads": eff_threads,
        },
    )


def _extract_sarif_flows(
    result: dict[str, Any],
    project_root: Path | None = None,
    prefix: str = "",
) -> list[list[dict[str, Any]]]:
    """Extract threadFlow hops from a SARIF result."""
    flows: list[list[dict[str, Any]]] = []
    for cf in result.get("codeFlows", []):
        for tf in cf.get("threadFlows", []):
            hops: list[dict[str, Any]] = []
            for idx, loc in enumerate(tf.get("locations", []), start=1):
                phys = loc.get("location", {}).get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                if project_root is not None:
                    uri = _normalize_repo_rel_path(uri, project_root, prefix)
                region = phys.get("region", {})
                msg = loc.get("location", {}).get("message", {}).get("text", "")
                hops.append(
                    {
                        "step": idx,
                        "file": uri,
                        "line": region.get("startLine", 0),
                        "column": region.get("startColumn", 0),
                        "message": msg,
                    }
                )
            if hops:
                flows.append(hops)
    return flows


def _parse_sarif_findings(
    sarif_path: Path,
    lang: str,
    db_dir: Path,
    suite: str,
    elapsed: float,
    severity_filter: list[str] | None,
    rule_filter: str,
    exclude_paths: list[str] | None,
    offset: int,
    max_results: int,
    project_root: Path | None = None,
    subproject_path: str = "",
) -> dict[str, Any]:
    """Filter, paginate, and format SARIF scan results with repo-relative normalized paths."""
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    runs = sarif.get("runs", [])
    raw_results = runs[0].get("results", []) if runs else []
    prefix = _db_subproject_prefix(project_root, db_dir, subproject_path) if project_root else ""

    rule_meta: dict[str, dict[str, Any]] = {}
    if runs:
        for r in runs[0].get("tool", {}).get("driver", {}).get("rules", []):
            rule_meta[r.get("id", "")] = r

    allowed_levels = {s.lower() for s in severity_filter} if severity_filter else None
    rule_re = re.compile(rule_filter, re.IGNORECASE) if rule_filter else None
    active_excludes = DEFAULT_EXCLUDE_PATHS if exclude_paths is None else exclude_paths

    findings: list[dict[str, Any]] = []
    excluded_count = 0
    for item in raw_results:
        rule_id = item.get("ruleId", "")
        level = item.get("level", "warning")
        msg = item.get("message", {}).get("text", "")
        if allowed_levels and level.lower() not in allowed_levels:
            continue
        if rule_re and not (rule_re.search(rule_id) or rule_re.search(msg)):
            continue

        locs = []
        for loc in item.get("locations", []):
            phys = loc.get("physicalLocation", {})
            reg = phys.get("region", {})
            raw_uri = phys.get("artifactLocation", {}).get("uri", "")
            norm_uri = _normalize_repo_rel_path(raw_uri, project_root, prefix) if project_root else raw_uri
            locs.append(
                {
                    "file": norm_uri,
                    "start_line": reg.get("startLine", 0),
                    "end_line": reg.get("endLine", reg.get("startLine", 0)),
                }
            )

        if active_excludes and locs:
            primary_file = locs[0]["file"].lstrip("./")
            if any(prefix_item in primary_file or primary_file.startswith(prefix_item) for prefix_item in active_excludes):
                excluded_count += 1
                continue

        meta = rule_meta.get(rule_id, {})
        findings.append(
            {
                "rule_id": rule_id,
                "level": level,
                "severity": meta.get("properties", {}).get("security-severity"),
                "cwe": [t for t in meta.get("properties", {}).get("tags", []) if "cwe" in t.lower()],
                "message": msg,
                "locations": locs,
                "code_flows": _extract_sarif_flows(item, project_root, prefix),
            }
        )

    total = len(findings)
    sliced = findings[offset:] if max_results <= 0 else findings[offset : offset + max_results]
    db_meta = _get_db_meta(project_root, db_dir, subproject_path) if project_root else {}
    incomplete_note = db_meta.get("incomplete_warning", "") if total == 0 else ""
    return {
        "status": "ok",
        "language": lang,
        "db_path": str(db_dir),
        **({"subproject_path": prefix} if prefix else {}),
        "suite": suite,
        "cached": elapsed == 0.0,
        "duration_sec": elapsed,
        "excluded_noise_count": excluded_count,
        "total_count": total,
        "offset": offset,
        "truncated": offset + len(sliced) < total,
        **({"note": incomplete_note} if incomplete_note else {}),
        "results": sliced,
    }


@mcp.tool()
def codeql_scan(
    project_path: str,
    suite: str = "code-scanning",
    db_path: str = "",
    language: str = "",
    subproject_path: str = "",
    severity_filter: list[str] | None = None,
    rule_filter: str = "",
    exclude_paths: list[str] | None = None,
    offset: int = 0,
    max_results: int = 50,
    rerun: bool = False,
    ram_mb: int = 0,
    threads: int = 0,
    wait_seconds: int = 45,
) -> str:
    """Run CodeQL security/quality query suite against an initialized database with noise filtering and async job fallback.

    Args:
        project_path: Absolute path to the repository root.
        suite: Query suite ('code-scanning' default, 'security-extended', 'security-and-quality') or explicit .ql/.qls path.
        db_path: Optional explicit CodeQL database path.
        language: Optional language hint when multiple DBs exist under .codeql/.
        subproject_path: Optional submodule path matching the initialized DB.
        severity_filter: Optional list of SARIF levels to keep (e.g. ['error', 'warning']).
        rule_filter: Optional substring or regex to match rule_id or message.
        exclude_paths: Path substrings/prefixes to exclude (omit for default test/third_party/deps filter; pass [] to include all).
        offset: Pagination offset.
        max_results: Maximum findings to return (0 = unlimited).
        rerun: Force re-running CodeQL analysis even if cached SARIF exists.
        ram_mb: Optional CodeQL memory limit in MB (--ram; 0 auto-sizes safely from host memory).
        threads: CodeQL worker threads (--threads; 0 picks a safe concurrency cap for host memory).
        wait_seconds: Seconds to wait synchronously before returning an async job_id (0 returns immediately).
    """
    project_root = Path(project_path).expanduser().resolve()
    try:
        db_dir, lang = _resolve_db(project_path, db_path, language, subproject_path)
    except FileNotFoundError as exc:
        return json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False)

    lang_suites = SUITE_MAP.get(lang, {})
    if suite in lang_suites:
        suite_path = str(Path(CODEQL_REPO) / lang_suites[suite])
        suite_key = suite
    else:
        cand = Path(suite)
        suite_path = str(cand if cand.is_absolute() else (Path(CODEQL_REPO) / suite))
        suite_key = hashlib.sha256(suite.encode("utf-8")).hexdigest()[:10]

    if not Path(suite_path).exists():
        return json.dumps({"status": "error", "error": f"Query suite/file not found: {suite_path}"}, ensure_ascii=False)

    cache_dir = db_dir / ".mcp-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    sarif_path = cache_dir / f"scan-{lang}-{suite_key}.sarif"

    if not rerun and sarif_path.exists():
        return json.dumps(
            _parse_sarif_findings(
                sarif_path, lang, db_dir, suite, 0.0, severity_filter, rule_filter, exclude_paths, offset, max_results,
                project_root=project_root, subproject_path=subproject_path,
            ),
            ensure_ascii=False,
        )

    eff_ram, eff_threads = _effective_codeql_resources(ram_mb, threads)
    cmd = [
        "database",
        "analyze",
        f"--threads={eff_threads}",
        str(db_dir),
        suite_path,
        f"--search-path={CODEQL_REPO}",
        "--format=sarif-latest",
        f"--output={sarif_path}",
    ]
    if eff_ram > 0:
        cmd.append(f"--ram={eff_ram}")

    def _finish(rc: int, elapsed: float, log_tail: str) -> dict[str, Any]:
        if rc != 0 or not sarif_path.exists():
            return {"status": "error", "duration_sec": elapsed, "error": log_tail[-2000:]}
        _prune_superseded_failed_jobs(project_root, "scan", subproject_path, suite)
        return _parse_sarif_findings(
            sarif_path, lang, db_dir, suite, elapsed, severity_filter, rule_filter, exclude_paths, offset, max_results,
            project_root=project_root, subproject_path=subproject_path,
        )

    _prune_superseded_failed_jobs(project_root, "scan", subproject_path, suite)
    return _launch_async_codeql_job(
        project_root=project_root,
        kind="scan",
        cmd_args=cmd,
        cwd=project_root,
        wait_seconds=wait_seconds,
        on_complete=_finish,
        lock_dir=db_dir,
        meta={
            "suite": suite,
            "subproject_path": _db_subproject_prefix(project_root, db_dir, subproject_path),
            "ram_mb": eff_ram,
            "threads": eff_threads,
        },
    )


def _lang_symbol_query(lang: str, pattern: str, kind: str) -> str:
    """Build a symbol-search QL query for C/C++ or other supported languages."""
    esc = _ql_escape(pattern)
    if lang == "cpp":
        if kind == "function":
            kind_pred = "d instanceof Function"
        elif kind == "class":
            kind_pred = "d instanceof Class"
        elif kind == "macro":
            return f"""import cpp
from Macro m
where m.getName().regexpMatch("(?i).*{esc}.*")
select
  "macro" as kind,
  m.getName() as qualified_name,
  m.getName() as name,
  m.getFile().getRelativePath() as file_path,
  m.getLocation().getStartLine() as start_line,
  m.getLocation().getEndLine() as end_line
"""
        else:
            kind_pred = "(d instanceof Function or d instanceof Class)"
        return f"""import cpp

string declKind(Declaration d) {{
  if d instanceof Class then result = "class"
  else result = "function"
}}

from Declaration d
where
  {kind_pred} and
  d.getName().regexpMatch("(?i).*{esc}.*")
select
  declKind(d) as kind,
  d.getQualifiedName() as qualified_name,
  d.getName() as name,
  d.getLocation().getFile().getRelativePath() as file_path,
  d.getLocation().getStartLine() as start_line,
  d.getLocation().getEndLine() as end_line
"""
    return f"""import {lang}
from Callable c
where c.getName().regexpMatch("(?i).*{esc}.*")
select
  "function" as kind,
  c.getQualifiedName() as qualified_name,
  c.getName() as name,
  c.getLocation().getFile().getRelativePath() as file_path,
  c.getLocation().getStartLine() as start_line,
  c.getLocation().getEndLine() as end_line
"""


@mcp.tool()
def codeql_search_symbol(
    project_path: str,
    query: str,
    kind: str = "all",
    db_path: str = "",
    language: str = "",
    subproject_path: str = "",
    exclude_noise: bool = True,
    max_results: int = 30,
) -> str:
    """Search functions, classes/structs, or macros in a CodeQL database.

    Args:
        project_path: Absolute path to the repository root.
        query: Symbol name substring or regex pattern.
        kind: Symbol kind filter ('all', 'function', 'class', 'macro').
        db_path: Optional explicit CodeQL database path.
        language: Optional language hint.
        subproject_path: Optional submodule path matching the initialized DB.
        exclude_noise: When True (default), filter out third_party, vendor, and test paths.
        max_results: Maximum symbols to return.
    """
    try:
        project_root = Path(project_path).expanduser().resolve()
        db_dir, lang = _resolve_db(project_path, db_path, language, subproject_path)
        prefix = _db_subproject_prefix(project_root, db_dir, subproject_path)
        ql = _lang_symbol_query(lang, query, kind)
        rows = _decode_tuples(_run_bqrs_query(db_dir, lang, "search_symbol", ql))
        for r in rows:
            r["file_path"] = _normalize_repo_rel_path(str(r.get("file_path", "")), project_root, prefix)
        if exclude_noise:
            rows = [r for r in rows if not _is_noise_file(str(r.get("file_path", "")))]
    except Exception as exc:
        return json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False)

    total = len(rows)
    sliced = rows[:max_results] if max_results > 0 else rows
    db_meta = _get_db_meta(project_root, db_dir, subproject_path)
    note = db_meta["incomplete_warning"] if total == 0 else ""
    return json.dumps(
        {
            "status": "ok",
            "language": lang,
            **({"subproject_path": prefix} if prefix else {}),
            "total_count": total,
            "truncated": len(sliced) < total,
            **({"note": note} if note else {}),
            "results": sliced,
        },
        ensure_ascii=False,
    )


@mcp.tool()
def codeql_callers(
    project_path: str,
    function_name: str,
    file_path: str = "",
    db_path: str = "",
    language: str = "",
    subproject_path: str = "",
    use_regex: bool = False,
    exclude_noise: bool = True,
    offset: int = 0,
    max_results: int = 50,
) -> str:
    """Find callers of a target function using CodeQL semantic call resolution.

    Args:
        project_path: Absolute path to the repository root.
        function_name: Target callee function name (or regex if use_regex=True).
        file_path: Optional relative file path filter on the callee or call site.
        db_path: Optional explicit CodeQL database path.
        language: Optional language hint.
        subproject_path: Optional submodule path matching the initialized DB.
        use_regex: Treat function_name as regex when True.
        offset: Pagination offset.
        max_results: Maximum caller records to return (0 = unlimited).
    """
    try:
        project_root = Path(project_path).expanduser().resolve()
        db_dir, lang = _resolve_db(project_path, db_path, language, subproject_path)
        prefix = _db_subproject_prefix(project_root, db_dir, subproject_path)
        pat = _ql_escape(_regex_literal(function_name, use_regex))
        file_filter = ""
        if file_path:
            fesc = _ql_escape(file_path)
            file_filter = f'and (callee.getLocation().getFile().getRelativePath().matches("%{fesc}%") or call.getLocation().getFile().getRelativePath().matches("%{fesc}%"))'

        if lang == "cpp":
            ql = f"""import cpp
from Function caller, Function callee, FunctionCall call
where
  call.getEnclosingFunction() = caller and
  call.getTarget() = callee and
  (callee.getName().regexpMatch("{pat}") or callee.getQualifiedName().regexpMatch("{pat}"))
  {file_filter}
select
  caller.getQualifiedName() as caller_name,
  caller.getLocation().getFile().getRelativePath() as caller_file,
  caller.getLocation().getStartLine() as caller_line,
  callee.getQualifiedName() as callee_name,
  callee.getLocation().getFile().getRelativePath() as callee_file,
  callee.getLocation().getStartLine() as callee_line,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  call.toString() as call_expr
"""
        else:
            ql = f"""import {lang}
from Callable caller, Callable callee, Call call
where
  call.getEnclosingCallable() = caller and
  call.getCallee() = callee and
  callee.getName().regexpMatch("{pat}")
select
  caller.getQualifiedName() as caller_name,
  caller.getLocation().getFile().getRelativePath() as caller_file,
  caller.getLocation().getStartLine() as caller_line,
  callee.getQualifiedName() as callee_name,
  callee.getLocation().getFile().getRelativePath() as callee_file,
  callee.getLocation().getStartLine() as callee_line,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  call.toString() as call_expr
"""
        rows = _decode_tuples(_run_bqrs_query(db_dir, lang, "callers", ql))
        for r in rows:
            for fk in ("caller_file", "callee_file", "call_file"):
                if fk in r:
                    r[fk] = _normalize_repo_rel_path(str(r.get(fk, "")), project_root, prefix)
        if exclude_noise:
            rows = [r for r in rows if not _is_noise_file(str(r.get("call_file", "")))]
    except Exception as exc:
        return json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False)

    total = len(rows)
    sliced = rows[offset:] if max_results <= 0 else rows[offset : offset + max_results]
    db_meta = _get_db_meta(project_root, db_dir, subproject_path)
    note = db_meta["incomplete_warning"] if total == 0 else ""
    return json.dumps(
        {
            "status": "ok",
            "language": lang,
            **({"subproject_path": prefix} if prefix else {}),
            "total_count": total,
            "offset": offset,
            "truncated": offset + len(sliced) < total,
            **({"note": note} if note else {}),
            "results": sliced,
        },
        ensure_ascii=False,
    )


@mcp.tool()
def codeql_callees(
    project_path: str,
    function_name: str,
    file_path: str = "",
    line: int = 0,
    db_path: str = "",
    language: str = "",
    subproject_path: str = "",
    use_regex: bool = False,
    exclude_noise: bool = True,
    offset: int = 0,
    max_results: int = 50,
) -> str:
    """Find functions called from a caller function (optionally narrowed by file_path or call line).

    Args:
        project_path: Absolute path to the repository root.
        function_name: Caller function name (or regex if use_regex=True).
        file_path: Optional relative file path filter on the caller.
        line: Optional exact call-site line number.
        db_path: Optional explicit CodeQL database path.
        language: Optional language hint.
        subproject_path: Optional submodule path matching the initialized DB.
        use_regex: Treat function_name as regex when True.
        offset: Pagination offset.
        max_results: Maximum callee records to return (0 = unlimited).
    """
    try:
        project_root = Path(project_path).expanduser().resolve()
        db_dir, lang = _resolve_db(project_path, db_path, language, subproject_path)
        prefix = _db_subproject_prefix(project_root, db_dir, subproject_path)
        pat = _ql_escape(_regex_literal(function_name, use_regex))
        extra = ""
        if file_path:
            fesc = _ql_escape(file_path)
            extra += f'\n  and caller.getLocation().getFile().getRelativePath().matches("%{fesc}%")'
        if line > 0:
            extra += f"\n  and call.getLocation().getStartLine() = {int(line)}"

        if lang == "cpp":
            ql = f"""import cpp
from Function caller, Function callee, FunctionCall call
where
  call.getEnclosingFunction() = caller and
  call.getTarget() = callee and
  (caller.getName().regexpMatch("{pat}") or caller.getQualifiedName().regexpMatch("{pat}")){extra}
select
  caller.getQualifiedName() as caller_name,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  callee.getQualifiedName() as callee_name,
  callee.getLocation().getFile().getRelativePath() as callee_file,
  callee.getLocation().getStartLine() as callee_line,
  callee.getLocation().getEndLine() as callee_end_line
"""
        else:
            ql = f"""import {lang}
from Callable caller, Callable callee, Call call
where
  call.getEnclosingCallable() = caller and
  call.getCallee() = callee and
  caller.getName().regexpMatch("{pat}"){extra}
select
  caller.getQualifiedName() as caller_name,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  callee.getQualifiedName() as callee_name,
  callee.getLocation().getFile().getRelativePath() as callee_file,
  callee.getLocation().getStartLine() as callee_line,
  callee.getLocation().getEndLine() as callee_end_line
"""
        rows = _decode_tuples(_run_bqrs_query(db_dir, lang, "callees", ql))
        for r in rows:
            for fk in ("call_file", "callee_file"):
                if fk in r:
                    r[fk] = _normalize_repo_rel_path(str(r.get(fk, "")), project_root, prefix)
        if exclude_noise:
            rows = [r for r in rows if not _is_noise_file(str(r.get("callee_file", "")))]
    except Exception as exc:
        return json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False)

    total = len(rows)
    sliced = rows[offset:] if max_results <= 0 else rows[offset : offset + max_results]
    db_meta = _get_db_meta(project_root, db_dir, subproject_path)
    note = db_meta["incomplete_warning"] if total == 0 else ""
    return json.dumps(
        {
            "status": "ok",
            "language": lang,
            **({"subproject_path": prefix} if prefix else {}),
            "total_count": total,
            "offset": offset,
            "truncated": offset + len(sliced) < total,
            **({"note": note} if note else {}),
            "results": sliced,
        },
        ensure_ascii=False,
    )


def _build_taint_ql(
    lang: str,
    src_pat: str,
    sink_pat: str,
    source_file: str,
    sink_arg_index: int,
    barrier_pat: str,
) -> str:
    """Build a language-specific TaintTracking::Global path-problem query."""
    if lang == "cpp":
        file_pred = ""
        if source_file:
            fesc = _ql_escape(source_file)
            file_pred = f'and p.getFunction().getLocation().getFile().getRelativePath().matches("%{fesc}%")'
        arg_expr = f"call.getArgument({int(sink_arg_index)})" if sink_arg_index >= 0 else "call.getAnArgument()"
        barrier_block = ""
        if barrier_pat:
            besc = _ql_escape(barrier_pat)
            barrier_block = f"""
  predicate isBarrier(DataFlow::Node node) {{
    exists(FunctionCall bcall, Expr barg |
      (bcall.getTarget().getName().regexpMatch("{besc}") or bcall.getTarget().getQualifiedName().regexpMatch("{besc}"))
      and (barg = bcall or barg = bcall.getAnArgument())
      and (node.asExpr() = barg or node.asIndirectExpr() = barg)
    )
  }}"""
        return f"""/**
 * @name Custom MCP taint path
 * @description Inter-procedural taint flow between configured source and sink functions.
 * @kind path-problem
 * @problem.severity error
 * @id local/cpp/mcp-taint-path
 */
import cpp
import semmle.code.cpp.dataflow.new.TaintTracking

module McpTaintConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    exists(Parameter p |
      (p.getFunction().getName().regexpMatch("{src_pat}") or p.getFunction().getQualifiedName().regexpMatch("{src_pat}"))
      {file_pred}
      and (source.asParameter() = p or source.asParameter(1) = p)
    )
    or
    exists(FunctionCall c |
      (c.getTarget().getName().regexpMatch("{src_pat}") or c.getTarget().getQualifiedName().regexpMatch("{src_pat}"))
      and (source.asExpr() = c or source.asIndirectExpr() = c)
    )
  }}

  predicate isSink(DataFlow::Node sink) {{
    exists(FunctionCall call, Expr arg |
      (call.getTarget().getName().regexpMatch("{sink_pat}") or call.getTarget().getQualifiedName().regexpMatch("{sink_pat}"))
      and arg = {arg_expr}
      and (sink.asExpr() = arg or sink.asIndirectExpr() = arg)
    )
  }}{barrier_block}
}}

module McpTaintFlow = TaintTracking::Global<McpTaintConfig>;
import McpTaintFlow::PathGraph

from McpTaintFlow::PathNode source, McpTaintFlow::PathNode sink
where McpTaintFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Taint flow from $@ to $@.", source.getNode(), source.getNode().toString(), sink.getNode(), sink.getNode().toString()
"""

    if lang == "java":
        file_pred = ""
        if source_file:
            fesc = _ql_escape(source_file)
            file_pred = f'and p.getCallable().getLocation().getFile().getRelativePath().matches("%{fesc}%")'
        arg_expr = f"call.getArgument({int(sink_arg_index)})" if sink_arg_index >= 0 else "call.getAnArgument()"
        barrier_block = ""
        if barrier_pat:
            besc = _ql_escape(barrier_pat)
            barrier_block = f"""
  predicate isBarrier(DataFlow::Node node) {{
    exists(MethodCall bcall |
      bcall.getMethod().getName().regexpMatch("{besc}")
      and (node.asExpr() = bcall or node.asExpr() = bcall.getAnArgument())
    )
  }}"""
        return f"""/**
 * @name Custom Java MCP taint path
 * @description Inter-procedural taint flow between configured source and sink methods.
 * @kind path-problem
 * @problem.severity error
 * @id local/java/mcp-taint-path
 */
import java
import semmle.code.java.dataflow.TaintTracking

module McpTaintConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    exists(Parameter p |
      p.getCallable().getName().regexpMatch("{src_pat}")
      {file_pred}
      and source.asParameter() = p
    )
    or
    exists(MethodCall c |
      c.getMethod().getName().regexpMatch("{src_pat}")
      and source.asExpr() = c
    )
  }}

  predicate isSink(DataFlow::Node sink) {{
    exists(Call call |
      call.getCallee().getName().regexpMatch("{sink_pat}")
      and sink.asExpr() = {arg_expr}
    )
  }}{barrier_block}
}}

module McpTaintFlow = TaintTracking::Global<McpTaintConfig>;
import McpTaintFlow::PathGraph

from McpTaintFlow::PathNode source, McpTaintFlow::PathNode sink
where McpTaintFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Taint flow from $@ to $@.", source.getNode(), source.getNode().toString(), sink.getNode(), sink.getNode().toString()
"""

    raise ValueError(f"Custom codeql_taint_path supports 'cpp' and 'java'; database language is '{lang}'. Use codeql_scan or yasa-mcp for '{lang}'.")


@mcp.tool()
def codeql_taint_path(
    project_path: str,
    source_function: str = "",
    sink_function: str = "",
    source_preset: str = "",
    sink_preset: str = "",
    barrier_function: str = "",
    barrier_preset: str = "",
    source_file: str = "",
    sink_arg_index: int = -1,
    db_path: str = "",
    language: str = "",
    subproject_path: str = "",
    max_results: int = 20,
    ram_mb: int = 0,
    threads: int = 0,
) -> str:
    """Trace inter-procedural taint paths from source_function/preset to sink_function/preset with optional sanitizer barrier exclusion.

    Args:
        project_path: Absolute path to the repository root.
        source_function: Source function name or regex (matches parameters and call return values).
        sink_function: Sink function name or regex (matches call arguments).
        source_preset: Optional C/C++ source preset ('network', 'rpc_bson', 'cli', 'env', 'file').
        sink_preset: Optional C/C++ sink preset ('command', 'memory', 'overflow_alloc', 'format', 'path').
        barrier_function: Optional sanitizer/validation function name or regex to block false-positive paths.
        barrier_preset: Optional C/C++ barrier preset ('bounds_assert' covers SafeInt/min/clamp/validateLength/checkBounds/checkedCast).
        source_file: Optional relative path filter on the source function.
        sink_arg_index: Optional 0-based argument index on sink_function (-1 matches any argument).
        db_path: Optional explicit CodeQL database path.
        language: Optional language hint.
        subproject_path: Optional submodule path matching the initialized DB.
        max_results: Maximum taint paths to return.
        ram_mb: Optional CodeQL memory limit in MB (--ram; 0 auto-sizes safely from host memory).
        threads: CodeQL worker threads (--threads; 0 picks a safe concurrency cap for host memory).
    """
    try:
        project_root = Path(project_path).expanduser().resolve()
        db_dir, lang = _resolve_db(project_path, db_path, language, subproject_path)
        prefix = _db_subproject_prefix(project_root, db_dir, subproject_path)
        effective_src = source_function.strip()
        if source_preset and source_preset in SOURCE_PRESETS_CPP:
            preset_pat = SOURCE_PRESETS_CPP[source_preset]
            effective_src = f"({effective_src}|{preset_pat})" if effective_src else preset_pat

        effective_sink = sink_function.strip()
        if sink_preset and sink_preset in SINK_PRESETS_CPP:
            preset_pat = SINK_PRESETS_CPP[sink_preset]
            effective_sink = f"({effective_sink}|{preset_pat})" if effective_sink else preset_pat

        effective_barrier = barrier_function.strip()
        if barrier_preset and barrier_preset in BARRIER_PRESETS_CPP:
            bpat = BARRIER_PRESETS_CPP[barrier_preset]
            effective_barrier = f"({effective_barrier}|{bpat})" if effective_barrier else bpat

        if not effective_src or not effective_sink:
            return json.dumps(
                {
                    "status": "error",
                    "error": "Both source (source_function or source_preset) and sink (sink_function or sink_preset) must be provided.",
                },
                ensure_ascii=False,
            )

        ql = _build_taint_ql(
            lang=lang,
            src_pat=_ql_escape(effective_src),
            sink_pat=_ql_escape(effective_sink),
            source_file=source_file,
            sink_arg_index=sink_arg_index,
            barrier_pat=effective_barrier,
        )
        qpack_dir = _ensure_query_pack(db_dir, lang)
        qhash = hashlib.sha256(ql.encode("utf-8")).hexdigest()[:12]
        ql_file = qpack_dir / f"taint_{qhash}.ql"
        sarif_file = qpack_dir / f"taint_{qhash}.sarif"
        if not ql_file.exists():
            ql_file.write_text(ql, encoding="utf-8")

        eff_ram, eff_threads = _effective_codeql_resources(ram_mb, threads)
        cmd = [
            "database",
            "analyze",
            f"--threads={eff_threads}",
            str(db_dir),
            str(ql_file),
            f"--search-path={CODEQL_REPO}",
            "--format=sarif-latest",
            f"--output={sarif_file}",
        ]
        if eff_ram > 0:
            cmd.append(f"--ram={eff_ram}")

        t0 = time.monotonic()
        with _db_analysis_lock(db_dir):
            res = _run_codeql(cmd, timeout=300)
        elapsed = round(time.monotonic() - t0, 2)
        if res.returncode != 0:
            return json.dumps(
                {"status": "error", "error": (res.stderr or res.stdout)[-2000:]},
                ensure_ascii=False,
            )

        sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
        runs = sarif.get("runs", [])
        raw_results = runs[0].get("results", []) if runs else []
        paths: list[dict[str, Any]] = []
        for item in raw_results[: max_results if max_results > 0 else None]:
            locs = item.get("locations", [])
            sink_phys = locs[0].get("physicalLocation", {}) if locs else {}
            sink_uri = _normalize_repo_rel_path(sink_phys.get("artifactLocation", {}).get("uri", ""), project_root, prefix)
            paths.append(
                {
                    "message": item.get("message", {}).get("text", ""),
                    "sink_location": {
                        "file": sink_uri,
                        "line": sink_phys.get("region", {}).get("startLine", 0),
                    },
                    "hops": _extract_sarif_flows(item, project_root, prefix),
                }
            )

        db_meta = _get_db_meta(project_root, db_dir, subproject_path)
        note = db_meta["incomplete_warning"] if len(raw_results) == 0 else ""
        return json.dumps(
            {
                "status": "ok",
                "language": lang,
                "db_path": str(db_dir),
                **({"subproject_path": prefix} if prefix else {}),
                "duration_sec": elapsed,
                "total_count": len(raw_results),
                "truncated": max_results > 0 and len(raw_results) > max_results,
                **({"note": note} if note else {}),
                "results": paths,
            },
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False)


if __name__ == "__main__":
    mcp.run(transport="stdio")

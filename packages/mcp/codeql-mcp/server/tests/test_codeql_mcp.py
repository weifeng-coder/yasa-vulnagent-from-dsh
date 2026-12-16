"""End-to-end smoke tests for codeql-mcp tools, async jobs, slicing, barriers, and language routing."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SERVER_DIR))

import server  # noqa: E402


def test_python_repo_recommends_yasa() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cql_py_route_"))
    try:
        (tmp / "app.py").write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
        res = json.loads(server.codeql_init_db(str(tmp)))
        assert res["status"] == "recommend_yasa", res
        assert res["language"] == "python", res
        assert res["detection"]["recommended_backend"] == "yasa-mcp", res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_cpp_async_slicing_barrier_and_stdio_mcp() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cql_cpp_adv_"))
    try:
        sub = tmp / "modules" / "rpc"
        sub.mkdir(parents=True)
        (sub / "Makefile").write_text("all:\n\tgcc -c vuln.c -o vuln.o\n", encoding="utf-8")
        (sub / "vuln.c").write_text(
            '#include <stdlib.h>\n'
            'const char *sanitize_arg(const char *s) {\n'
            '    return s;\n'
            '}\n'
            'void exec_cmd(const char *cmd_arg) {\n'
            '    system(cmd_arg);\n'
            '}\n'
            'void handle_req(const char *user_in) {\n'
            '    exec_cmd(user_in);\n'
            '}\n'
            'void handle_safe(const char *user_in) {\n'
            '    exec_cmd(sanitize_arg(user_in));\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '    if (argc > 1) {\n'
            '        handle_req(argv[1]);\n'
            '        handle_safe(argv[1]);\n'
            '    }\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )

        # 1. Async init DB with subproject_path and wait_seconds=0
        async_init = json.loads(
            server.codeql_init_db(
                str(tmp),
                language="cpp",
                subproject_path="modules/rpc",
                build_command="gcc -c vuln.c -o vuln.o",
                wait_seconds=0,
            )
        )
        assert async_init["status"] == "running", async_init
        job_id = async_init["job_id"]

        init_res = None
        for _ in range(60):
            st = json.loads(server.codeql_job_status(str(tmp), job_id))
            if st["status"] in {"ready", "error"}:
                init_res = st
                break
            time.sleep(0.5)
        assert init_res and init_res["status"] == "ready", init_res
        assert init_res["subproject_path"] == "modules/rpc", init_res

        # 2. Reuse cached DB
        reuse_res = json.loads(server.codeql_init_db(str(tmp), subproject_path="modules/rpc"))
        assert reuse_res["status"] == "ready" and reuse_res["reused"] is True, reuse_res

        # 3. Search symbol, callers, callees scoped by subproject_path
        sym_res = json.loads(server.codeql_search_symbol(str(tmp), "exec", subproject_path="modules/rpc"))
        assert sym_res["status"] == "ok" and any(r["name"] == "exec_cmd" for r in sym_res["results"]), sym_res

        callers_res = json.loads(server.codeql_callers(str(tmp), "exec_cmd", subproject_path="modules/rpc"))
        assert callers_res["status"] == "ok" and any(r["caller_name"] == "handle_req" for r in callers_res["results"]), callers_res

        callees_res = json.loads(server.codeql_callees(str(tmp), "handle_req", subproject_path="modules/rpc"))
        assert callees_res["status"] == "ok" and any(r["callee_name"] == "exec_cmd" for r in callees_res["results"]), callees_res

        # 4. Taint path with sink_preset and barrier_function
        taint_raw = json.loads(
            server.codeql_taint_path(
                str(tmp),
                source_function="handle_.*",
                sink_preset="command",
                subproject_path="modules/rpc",
            )
        )
        assert taint_raw["status"] == "ok" and taint_raw["total_count"] >= 1, taint_raw
        raw_hops = taint_raw["results"][0]["hops"]
        assert any("sanitize_arg" in h["message"] for flow in raw_hops for h in flow), raw_hops

        taint_filtered = json.loads(
            server.codeql_taint_path(
                str(tmp),
                source_function="handle_.*",
                sink_preset="command",
                barrier_function="sanitize_arg",
                subproject_path="modules/rpc",
            )
        )
        assert taint_filtered["status"] == "ok" and taint_filtered["total_count"] >= 1, taint_filtered
        filtered_hops = taint_filtered["results"][0]["hops"]
        assert len(filtered_hops) < len(raw_hops), (len(filtered_hops), len(raw_hops))
        assert not any("sanitize_arg" in h["message"] for flow in filtered_hops for h in flow), filtered_hops

        # 5. Security scan
        scan_res = json.loads(
            server.codeql_scan(str(tmp), suite="code-scanning", subproject_path="modules/rpc", wait_seconds=180)
        )
        assert scan_res["status"] == "ok", scan_res

        # 6. Stdio MCP tools/list includes new job tools
        proc = subprocess.Popen(
            [str(SERVER_DIR / "run-codeql-mcp.sh")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            assert proc.stdin and proc.stdout
            proc.stdin.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1.0"},
                        },
                    }
                )
                + "\n"
            )
            proc.stdin.flush()
            assert "CodeQL MCP" in proc.stdout.readline()
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
            proc.stdin.flush()
            tool_names = [t["name"] for t in json.loads(proc.stdout.readline())["result"]["tools"]]
            for expected in [
                "codeql_init_db",
                "codeql_job_status",
                "codeql_job_cancel",
                "codeql_scan",
                "codeql_search_symbol",
                "codeql_callers",
                "codeql_callees",
                "codeql_taint_path",
            ]:
                assert expected in tool_names, tool_names
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_makefile_force_rebuild_and_incomplete_db_rejection() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cql_invalid_db_"))
    try:
        (tmp / "Makefile").write_text("all:\n\techo ok\n", encoding="utf-8")
        assert server._auto_cpp_build_command(tmp) == "make -B -j$(nproc)"

        broken_db = tmp / ".codeql" / "db-cpp"
        broken_db.mkdir(parents=True)
        (broken_db / "codeql-database.yml").write_text("primaryLanguage: cpp\n", encoding="utf-8")
        assert not server._is_valid_codeql_db(broken_db, "cpp")

        try:
            server._resolve_db(str(tmp), language="cpp")
            raise AssertionError("Expected FileNotFoundError for incomplete DB")
        except FileNotFoundError:
            pass
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_python_repo_recommends_yasa()
    print("test_python_repo_recommends_yasa PASSED")
    test_makefile_force_rebuild_and_incomplete_db_rejection()
    print("test_makefile_force_rebuild_and_incomplete_db_rejection PASSED")
    test_cpp_async_slicing_barrier_and_stdio_mcp()
    print("test_cpp_async_slicing_barrier_and_stdio_mcp PASSED")

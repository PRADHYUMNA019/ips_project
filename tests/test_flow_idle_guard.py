"""The kernel flow-idle check must not underflow (UNIT TEST, no kernel involved).

`now_ns` and `last_seen_ns` are unsigned in eBPF. If a packet is handled with a
timestamp slightly older than the one already stored, a bare subtraction wraps to
a huge value and the live flow is treated as idle. This compiles the condition
taken from ebpf/ips_engine.c as ordinary C and runs it; it does not load XDP.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "ebpf" / "ips_engine.c"


def _condition() -> str:
    found = re.findall(r"\} else if \((.*FLOW_IDLE_NS)\) \{", SOURCE.read_text(encoding="utf-8"))
    assert len(found) == 1, "expected exactly one flow-idle condition"
    return found[0]


def test_flow_idle_condition_handles_older_timestamp(tmp_path: Path) -> None:
    compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("no C compiler")
    program = tmp_path / "idle.c"
    program.write_text(
        "#include <stdint.h>\n"
        "#define FLOW_IDLE_NS 120000000000ULL\n"
        "struct r { uint64_t last_seen_ns; };\n"
        "static int idle(uint64_t now_ns, uint64_t last)\n"
        "{ struct r v = { last }; struct r *rec = &v;\n"
        f"  return ({_condition()}) ? 1 : 0; }}\n"
        "int main(void) {\n"
        "  uint64_t t = 1000000000000ULL;\n"
        "  if (idle(t - 1, t)) return 1;\n"
        "  if (idle(t, t)) return 2;\n"
        "  if (idle(t + FLOW_IDLE_NS, t)) return 3;\n"
        "  if (!idle(t + FLOW_IDLE_NS + 1, t)) return 4;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    binary = tmp_path / "idle"
    subprocess.run([compiler, str(program), "-o", str(binary)], check=True)
    assert subprocess.run([str(binary)], check=False).returncode == 0

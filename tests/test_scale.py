"""Shapes found in real packages that once made the analyzer run for minutes."""
import time

from keynonce_guard.analyzer import CryptoAnalyzer, import_index


def test_forwarding_wrappers_and_large_tables_stay_fast() -> None:
    methods = [f"m{i}" for i in range(40)]
    wrappers = "\n".join(
        f"class C{c}:\n    def __init__(self, inner): self.inner = inner\n" + "".join(
            f"    def {m}(self, x=None): return self.inner.{m}(x).{methods[(i + 1) % 40]}(x)\n"
            for i, m in enumerate(methods)) for c in range(6))
    helpers = "".join(f"def h{i}(a, b=1): return h{(i + 1) % 30}(h{(i + 7) % 30}(a), b)\n"
                      for i in range(30))
    table = "".join(f"ID_{i} = {i}\n" for i in range(8000))
    started = time.perf_counter()
    analyzer = CryptoAnalyzer()
    for source in (wrappers, helpers, table):
        exports = analyzer.summarize(source, "a.py")
        assert analyzer.analyze(source, "a.py", "S-1", import_index([exports])) == []
    assert time.perf_counter() - started < 30

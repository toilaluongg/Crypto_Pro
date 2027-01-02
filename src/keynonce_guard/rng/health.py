"""SP 800-90B health tests and one min-entropy estimate, on lab raw output only.

- Repetition Count Test (§4.4.1) and Adaptive Proportion Test (§4.4.2), cutoffs from the claimed
  min-entropy H per sample and false-alarm probability alpha = 2^-20.
- Most Common Value estimate (§6.3.1).

These are supporting diagnostics (topic §23 and CR-01): passing them does not show unpredictability
(a seeded LCG or a repeated seed passes), and they never override a deterministic finding.
Samples are bytes (8-bit symbols). Raw values must stay in the isolated lab; production telemetry
carries fingerprints only.
"""

from __future__ import annotations

import itertools
import math
from collections import Counter
from typing import Any

ALPHA_LOG2 = 20  # alpha = 2^-20
APT_WINDOW = 512  # non-binary samples


def rct_cutoff(h: float) -> int:
    return 1 + math.ceil(ALPHA_LOG2 / h)


def apt_cutoff(h: float, window: int = APT_WINDOW) -> int:
    """Smallest c with P[Binomial(W, 2^-H) >= c] <= alpha, i.e. 1 + CRITBINOM(W, 2^-H, 1-alpha)."""
    p = 2.0 ** -h
    alpha = 2.0 ** -ALPHA_LOG2
    tail = 1.0
    for c in range(window + 1):
        # tail = P[X >= c]
        if tail <= alpha:
            return c
        tail -= math.comb(window, c) * p ** c * (1 - p) ** (window - c)
    return window + 1


def repetition_count_test(samples: bytes, h: float) -> dict[str, Any]:
    cutoff, longest, run = rct_cutoff(h), 1, 1
    for prev, cur in itertools.pairwise(samples):
        run = run + 1 if cur == prev else 1
        longest = max(longest, run)
    return {"cutoff": cutoff, "longest_run": longest if samples else 0,
            "passed": not samples or longest < cutoff}


def adaptive_proportion_test(samples: bytes, h: float,
                             window: int = APT_WINDOW) -> dict[str, Any]:
    cutoff, worst, windows = apt_cutoff(h, window), 0, 0
    for start in range(0, len(samples) - window + 1, window):
        block = samples[start:start + window]
        worst = max(worst, block.count(block[0]))
        windows += 1
    return {"cutoff": cutoff, "window": window, "windows": windows, "max_count": worst,
            "passed": worst < cutoff}


def most_common_value_entropy(samples: bytes) -> float | None:
    n = len(samples)
    if n < 2:
        return None
    p_hat = max(Counter(samples).values()) / n
    p_u = min(1.0, p_hat + 2.576 * math.sqrt(p_hat * (1 - p_hat) / (n - 1)))
    return round(-math.log2(p_u), 4)


def health_report(samples: bytes, claimed_h: float = 7.0) -> dict[str, Any]:
    """`claimed_h`: bits of min-entropy per byte the simulated source claims."""
    rct = repetition_count_test(samples, claimed_h)
    apt = adaptive_proportion_test(samples, claimed_h)
    mcv = most_common_value_entropy(samples)
    return {"samples": len(samples), "claimed_min_entropy_per_byte": claimed_h,
            "rct": rct, "apt": apt, "mcv_min_entropy_per_byte": mcv,
            "passed": rct["passed"] and apt["passed"] and (mcv is None or mcv >= claimed_h * 0.9)}

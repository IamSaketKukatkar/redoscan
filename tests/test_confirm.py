"""Growth classification on synthetic timing series (clearly made-up numbers, no engine involved)."""

import itertools
import math

import pytest

from redoscan import confirm
from redoscan.sandbox import Measurement


def series(fn, counts, pump=1):
    return Measurement(points=[(n, n * pump + 2, fn(n * pump + 2), False) for n in counts])


COUNTS = confirm.schedule(1, 2, 30_000)


def cut(m, limit=0.25):
    """Stop the series where the real measurement loop would stop."""
    out = []
    for p in m.points:
        out.append(p)
        if p[2] > limit:
            break
    m.points = out
    return m


def test_schedule_is_dense_then_geometric_and_respects_the_cap():
    counts = confirm.schedule(pump_len=3, fixed_len=10, max_length=3000)
    assert counts[:32] == list(range(1, 33))
    assert all(b > a for a, b in itertools.pairwise(counts))
    assert counts[-1] * 3 + 10 <= 3000
    assert confirm.schedule(10, 0, 5) == [1]  # always at least one measurement


def test_linear_growth_is_not_confirmed():
    result = confirm.classify(cut(series(lambda n: 2e-6 * n, COUNTS)))
    assert result.status == "unconfirmed" and not result.confirmed
    assert "linearly" in result.reason


def test_fast_regex_is_not_confirmed_even_if_the_slope_is_steep():
    result = confirm.classify(series(lambda n: 1e-12 * n * n, COUNTS))
    assert result.status == "unconfirmed" and result.reason.startswith("fast")


@pytest.mark.parametrize("degree", [2, 3, 4])
def test_polynomial_degree_is_recovered(degree):
    result = confirm.classify(cut(series(lambda n: 1e-9 * n**degree + 1e-6, COUNTS)))
    assert result.status == "polynomial"
    assert abs(result.degree - degree) < 0.25
    assert result.r2 > 0.95


def test_exponential_growth_is_recognised_with_its_factor():
    result = confirm.classify(cut(series(lambda n: 1e-7 * 2.0 ** min(n, 200), COUNTS)))
    assert result.status == "exponential"
    assert 1.8 < result.factor < 2.2
    assert result.slowest[0] < 40


def test_a_timeout_counts_as_evidence():
    m = Measurement(points=[(n, n + 2, 1e-6 * 2.0**n, False) for n in range(1, 18)])
    m.timed_out = (18, 20)
    m.timeout_seconds = 3.0
    result = confirm.classify(m)
    assert result.status == "exponential" and result.timed_out
    assert result.slowest == (20, 3.0)


def test_jump_from_instant_to_timeout_is_exponential():
    m = Measurement(points=[(n, n * 4, 1e-6, False) for n in range(1, 30)])
    m.timed_out = (30, 120)
    m.timeout_seconds = 3.0
    assert confirm.classify(m).status == "exponential"


def test_noise_spikes_are_flattened():
    m = cut(series(lambda n: 1e-9 * n * n, COUNTS), limit=0.4)
    # Make every fifth point (but not the last one) six times too slow, as if
    # another process had taken the core during that measurement.
    m.points = [
        (n, length, t * 6 if i % 5 == 0 and i != len(m.points) - 1 else t, hit)
        for i, (n, length, t, hit) in enumerate(m.points)
    ]
    result = confirm.classify(m)
    assert result.status == "polynomial"
    assert abs(result.degree - 2) < 0.3


def test_error_and_empty_measurements():
    assert confirm.classify(Measurement(error="re.compile failed: boom")).reason.startswith(
        "re.compile failed"
    )
    assert confirm.classify(Measurement()).status == "unconfirmed"
    one = Measurement(points=[(1, 3, 0.5, False)])
    assert confirm.classify(one).status == "unconfirmed"


def test_fit_handles_degenerate_input():
    assert confirm._fit([1.0, 1.0], [2.0, 3.0]) == (0.0, 0.0)
    slope, r2 = confirm._fit([0.0, 1.0, 2.0], [1.0, 3.0, 5.0])
    assert math.isclose(slope, 2.0) and math.isclose(r2, 1.0)

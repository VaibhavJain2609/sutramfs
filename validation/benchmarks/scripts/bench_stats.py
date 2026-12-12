"""Statistics for benchmark timings, using only the Python standard library."""

from collections import Counter, defaultdict
import math
import statistics

NOISY_CV = 0.05
CLAIM_P = 0.01


def summarize(samples):
    """Return seconds, except CV (population standard deviation divided by mean)."""
    ordered = sorted(samples)
    median = statistics.median(ordered)
    cv = statistics.pstdev(ordered) / statistics.mean(ordered)
    iqr = 0.0
    if len(ordered) > 1:
        q1, _, q3 = statistics.quantiles(ordered, n=4, method="inclusive")
        iqr = q3 - q1
    return {
        "n": len(ordered),
        "median": median,
        "iqr": iqr,
        "p90": ordered[math.ceil(0.9 * len(ordered)) - 1],
        "mad": statistics.median(abs(sample - median) for sample in ordered),
        "cv": cv,
        "noisy": cv > NOISY_CV,
    }


def mann_whitney_u(a, b):
    """Return U for A and a two-sided p-value, with average ranks for ties."""
    n, m = len(a), len(b)
    ranks = []
    observed = 0
    position = 0
    a_counts = Counter(a)
    for value, count in sorted(Counter([*a, *b]).items()):
        rank = 2 * position + count + 1  # doubled average rank, kept integral
        ranks.append((rank, count))
        observed += rank * a_counts[value]
        position += count

    u = (observed - n * (n + 1)) / 2
    if n + m <= 30:
        # Permute group labels over the observed ranks. Tied groups contribute
        # binomial multiplicity, so the exact null also handles tied timings.
        states = {(0, 0): 1}
        for rank, count in ranks:
            updated = defaultdict(int)
            for (used, total), ways in states.items():
                for taken in range(min(count, n - used) + 1):
                    updated[used + taken, total + rank * taken] += ways * math.comb(count, taken)
            states = updated
        center = n * (n + m + 1)
        distance = abs(observed - center)
        extreme = sum(ways for (used, total), ways in states.items()
                      if used == n and abs(total - center) >= distance)
        return u, extreme / math.comb(n + m, n)

    total = n + m
    ties = sum(count ** 3 - count for _, count in ranks)
    variance = n * m / 12 * (total + 1 - ties / (total * (total - 1)))
    if variance <= 0:
        return u, 1.0
    z = max(0, abs(u - n * m / 2) - 0.5) / math.sqrt(variance)
    return u, math.erfc(z / math.sqrt(2))

"""AGASA (Adaptive Genetic Algorithm + Simulated Annealing) storage/routing optimizer.

Evaluates multi-objective fitness scores over Hybrid Trust, Urgency, Data Size,
Storage Cost, and live Node Resource Availability for Flowchart Step 4.
"""

from __future__ import annotations

import math
import random

ALGORITHM_NOTE = "Adaptive Genetic Algorithm + Simulated Annealing (AGASA)"

_URGENCY_WEIGHT = {
    "low": 0.45,
    "normal": 0.65,
    "high": 0.85,
    "urgent": 0.90,
    "emergency": 1.00,
}

_STRATEGIES = (
    {
        "name": "pinata_ipfs_and_cache",
        "label": "Pinata IPFS (Encrypted) + Local Cache",
        "base_cost": 0.25,
        "resilience": 0.95,
        "requires_pinata": True,
    },
    {
        "name": "local_encrypted",
        "label": "Host Local Encrypted Storage",
        "base_cost": 0.15,
        "resilience": 0.78,
        "requires_pinata": False,
    },
    {
        "name": "manual_review",
        "label": "Hold for Manual Security Review",
        "base_cost": 0.40,
        "resilience": 0.60,
        "requires_pinata": False,
    },
)


def _strategy_fitness(
    strategy: dict,
    *,
    hybrid_trust: float,
    urgency: str,
    file_size_kb: float,
    resource_availability: float,
    pinata_configured: bool,
    ai_risk_probability: float,
    weights: tuple[float, float, float, float],
) -> float:
    w_trust, w_urg, w_size, w_cost = weights
    trust_norm = max(0.0, min(1.0, float(hybrid_trust) / 100.0))
    urg_norm = _URGENCY_WEIGHT.get((urgency or "normal").strip().lower(), 0.65)
    size_penalty = min(1.0, float(file_size_kb) / 10240.0)
    avail = max(0.0, min(1.0, float(resource_availability)))
    cost = strategy["base_cost"] + (0.15 * size_penalty)

    if strategy["requires_pinata"] and not pinata_configured:
        return 0.0

    name = strategy["name"]
    if name == "manual_review":
        # Manual review gains fitness when risk is high or trust is low.
        risk_need = max(ai_risk_probability, 1.0 - trust_norm)
        raw = 0.55 * risk_need + 0.25 * (1.0 - avail) + 0.20 * size_penalty
        return round(max(0.0, min(100.0, raw * 100.0)), 2)

    security_term = w_trust * trust_norm * (1.0 - 0.5 * ai_risk_probability)
    urgency_term = w_urg * urg_norm * strategy["resilience"] * avail
    size_term = w_size * (1.0 - 0.4 * size_penalty)
    cost_term = w_cost * (1.0 - cost)
    score = max(0.0, min(1.0, security_term + urgency_term + size_term + cost_term))
    return round(score * 100.0, 2)


def _normalize_weights(vec: list[float]) -> tuple[float, float, float, float]:
    clipped = [max(0.05, float(v)) for v in vec]
    total = sum(clipped)
    return tuple(v / total for v in clipped)  # type: ignore[return-value]


def agasa_optimize(
    *,
    hybrid_trust: float,
    urgency: str = "normal",
    file_size_kb: float = 10.0,
    resource_availability: float = 1.0,
    pinata_configured: bool = False,
    ai_risk_probability: float = 0.1,
    seed: int = 42,
) -> dict:
    """Run AGASA weight adaptation + annealing to score storage/routing options."""
    rng = random.Random(seed)
    base_weights = [0.40, 0.25, 0.20, 0.15]

    # Adaptive Genetic Algorithm: evolve weight vectors within tight bounds around baseline
    population = [base_weights[:]]
    for _ in range(7):
        candidate = [
            max(0.10, min(0.60, w + rng.uniform(-0.08, 0.08)))
            for w in base_weights
        ]
        population.append(list(_normalize_weights(candidate)))

    def eval_weights(w_vec: list[float]) -> tuple[float, list[dict]]:
        norm_w = _normalize_weights(w_vec)
        scored = []
        for strat in _STRATEGIES:
            s_val = _strategy_fitness(
                strat,
                hybrid_trust=hybrid_trust,
                urgency=urgency,
                file_size_kb=file_size_kb,
                resource_availability=resource_availability,
                pinata_configured=pinata_configured,
                ai_risk_probability=ai_risk_probability,
                weights=norm_w,
            )
            scored.append(
                {
                    "strategy": strat["name"],
                    "label": strat["label"],
                    "fitness_score": s_val,
                    "available": not (strat["requires_pinata"] and not pinata_configured),
                }
            )
        best = max(scored, key=lambda item: item["fitness_score"])
        return best["fitness_score"], scored

    for _gen in range(4):
        ranked = sorted(population, key=lambda w: eval_weights(w)[0], reverse=True)
        parents = ranked[:4]
        next_pop = parents[:]
        while len(next_pop) < 8:
            p1, p2 = rng.sample(parents, 2)
            child = [(a + b) / 2.0 + rng.uniform(-0.03, 0.03) for a, b in zip(p1, p2)]
            next_pop.append(list(_normalize_weights(child)))
        population = next_pop

    best_w = max(population, key=lambda w: eval_weights(w)[0])
    best_score, _ = eval_weights(best_w)

    # Simulated Annealing local refinement
    temp = 1.0
    for _step in range(10):
        neighbor = list(
            _normalize_weights([w + rng.uniform(-0.04, 0.04) * temp for w in best_w])
        )
        n_score, _ = eval_weights(neighbor)
        if n_score >= best_score or rng.random() < math.exp((n_score - best_score) / max(0.05, temp)):
            best_w = neighbor
            best_score = n_score
        temp *= 0.78

    _, final_candidates = eval_weights(best_w)
    available_candidates = [c for c in final_candidates if c["available"]]
    chosen = max(available_candidates, key=lambda item: item["fitness_score"])

    return {
        "recommended_strategy": chosen["strategy"],
        "recommended_label": chosen["label"],
        "fitness_score": chosen["fitness_score"],
        "candidates": final_candidates,
        "optimized_weights": {
            "trust": round(best_w[0], 3),
            "urgency": round(best_w[1], 3),
            "data_size": round(best_w[2], 3),
            "cost": round(best_w[3], 3),
        },
        "algorithm_note": ALGORITHM_NOTE,
    }

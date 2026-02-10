from __future__ import annotations

import argparse
import random
from dataclasses import dataclass
from typing import Dict, List, Optional

import matplotlib.pyplot as plt

from tor_consensus import (
    build_pools_from_consensus,
    downscale_pools,
    build_weight_table,
    ConsensusRelay,
)


@dataclass
class ClientState:
    guard: Optional[ConsensusRelay] = None
    guard_uses_left: int = 0


def pick_one(pop: List[ConsensusRelay], w: List[int], rng: random.Random) -> ConsensusRelay:
    return rng.choices(pop, weights=w, k=1)[0]


def simulate(
    consensus_path: str,
    clients: int,
    steps: int,
    guards: int,
    middles: int,
    exits: int,
    guard_lifetime: int,
    seed: int,
    usable_only: bool,
    min_bw: int,
    uniform_downscale: bool,
):
    rng = random.Random(seed)

    pools_full = build_pools_from_consensus(
        consensus_path,
        usable_only=usable_only,
        min_bw=min_bw,
        include_exits=True,
    )

    pools = downscale_pools(
        pools_full,
        num_guards=guards,
        num_middles=middles,
        num_exits=exits,
        seed=seed,
        weighted=(not uniform_downscale),
    )

    guard_pop, guard_w = build_weight_table(pools.guards)
    mid_pop, mid_w = build_weight_table(pools.middles)
    exit_pop, exit_w = build_weight_table(pools.exits)

    client_states = [ClientState() for _ in range(clients)]

    avg_bottleneck_over_time: List[float] = []
    selection_counts: Dict[str, int] = {}

    def bump(r: ConsensusRelay):
        selection_counts[r.relay_id] = selection_counts.get(r.relay_id, 0) + 1

    for t in range(steps):
        bottlenecks: List[int] = []

        for c in client_states:
            # Persistent guard
            if c.guard is None or c.guard_uses_left <= 0:
                c.guard = pick_one(guard_pop, guard_w, rng)
                c.guard_uses_left = guard_lifetime
            guard = c.guard
            c.guard_uses_left -= 1

            # Middle (avoid duplicates)
            for _ in range(10):
                mid = pick_one(mid_pop, mid_w, rng)
                if mid.relay_id != guard.relay_id:
                    break

            # Exit (avoid duplicates)
            for _ in range(10):
                ex = pick_one(exit_pop, exit_w, rng)
                if ex.relay_id != guard.relay_id and ex.relay_id != mid.relay_id:
                    break

            bump(guard); bump(mid); bump(ex)
            bottlenecks.append(min(guard.bw, mid.bw, ex.bw))

        avg = sum(bottlenecks) / len(bottlenecks)
        avg_bottleneck_over_time.append(avg)

        if t % max(1, steps // 10) == 0:
            print(f"[t={t}] avg circuit bottleneck weight = {avg:.1f}")

    # Plot average bottleneck over time
    plt.figure(figsize=(12, 6))
    plt.plot(range(steps), avg_bottleneck_over_time, linewidth=2)
    plt.xlabel("Time Steps")
    plt.ylabel("Avg Circuit Bottleneck (Consensus Weight Units)")
    plt.title("Vanilla Tor (Consensus-driven): Average Circuit Bottleneck Over Time")
    plt.grid(True)
    plt.tight_layout()
    plt.show()

    # Plot top selected relays
    top = sorted(selection_counts.items(), key=lambda x: x[1], reverse=True)[:15]
    plt.figure(figsize=(12, 6))
    plt.bar([rid[:10] for rid, _ in top], [cnt for _, cnt in top])
    plt.xlabel("Relay ID (prefix)")
    plt.ylabel("Times Selected")
    plt.title("Most Frequently Selected Relays (Consensus weights)")
    plt.grid(True, axis="y")
    plt.tight_layout()
    plt.show()

    print("\n=== Summary ===")
    print(f"Consensus: {consensus_path}")
    print(f"Clients={clients}, Steps={steps}, Guard lifetime={guard_lifetime}")
    print(f"Relay set sizes: guards={guards} middles={middles} exits={exits}")
    print(f"Final avg bottleneck weight: {avg_bottleneck_over_time[-1]:.1f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--consensus", required=True, help="Path to a Tor consensus file")
    ap.add_argument("--clients", type=int, default=200)
    ap.add_argument("--steps", type=int, default=200)
    ap.add_argument("--guards", type=int, default=200)
    ap.add_argument("--middles", type=int, default=400)
    ap.add_argument("--exits", type=int, default=200)
    ap.add_argument("--guard_lifetime", type=int, default=30)
    ap.add_argument("--min_bw", type=int, default=1)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--usable_only", action="store_true", help="Require Running+Valid")
    ap.add_argument("--uniform_downscale", action="store_true", help="Downscale uniformly (not weight-biased)")
    args = ap.parse_args()

    simulate(
        consensus_path=args.consensus,
        clients=args.clients,
        steps=args.steps,
        guards=args.guards,
        middles=args.middles,
        exits=args.exits,
        guard_lifetime=args.guard_lifetime,
        seed=args.seed,
        usable_only=args.usable_only,
        min_bw=args.min_bw,
        uniform_downscale=args.uniform_downscale,
    )


if __name__ == "__main__":
    main()

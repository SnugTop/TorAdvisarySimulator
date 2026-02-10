from tor_consensus import (
    parse_consensus_meta,
    build_pools_from_consensus,
    downscale_pools,
    summarize_pools,
)

CONSENSUS_PATH = "data/consensus/consensus-2_9_26.txt"

def main():
    meta = parse_consensus_meta(CONSENSUS_PATH)
    print("=== META ===")
    print(meta)

    pools = build_pools_from_consensus(
        CONSENSUS_PATH,
        usable_only=True,
        min_bw=1,
        include_exits=True,
        convert_id_to_hex=False,
    )

    print("\n=== FULL POOLS (filtered) ===")
    print(summarize_pools(pools))

    print("\nExample Guard:", pools.guards[0])
    print("Example Exit:", pools.exits[0])

    small = downscale_pools(
        pools,
        num_guards=200,
        num_middles=400,
        num_exits=200,
        seed=1,
        weighted=True,
    )
    print("\n=== DOWNSCALED POOLS ===")
    print(summarize_pools(small))

    # sanity checks
    assert all(("Running" in r.flags and "Valid" in r.flags) for r in small.middles)
    assert all("Guard" in r.flags for r in small.guards)
    assert all(("Exit" in r.flags and "BadExit" not in r.flags) for r in small.exits)
    assert all(r.bw >= 1 for r in small.middles)

    print("\n Parser looks good: meta + pools + downscale + sanity checks passed.")

if __name__ == "__main__":
    main()

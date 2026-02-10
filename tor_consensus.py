"""
tor_consensus.py

A robust (but lightweight) Tor network-status consensus parser,
plus utilities to build Guard/Middle/Exit selection pools and downscale them to
experiment-sized relay sets.

Parses:
  - Header meta: valid-after, fresh-until, valid-until, consensus-method
  - Per-relay routerstatus:
      r  (nickname, identity digest, descriptor digest, timestamp, ip, orport, dirport)
      s  (flags)
      w  (Bandwidth=...)
      p  (exit policy summary) [optional but supported]
      a  (OR addresses)        [optional but supported]
      v  (version)             [optional but supported]
      pr (protocols)           [optional but supported]
      id (ed25519 identity)    [optional but supported when present]

Scaling:
  - Streaming parse (line-by-line)
  - Pool downscaling (uniform or bandwidth-weighted)
  - Precomputed weight tables for fast random.choices selection
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
import base64
import random


# ============================================================
# Data Models
# ============================================================

@dataclass(frozen=True)
class ConsensusMeta:
    valid_after: Optional[str] = None
    fresh_until: Optional[str] = None
    valid_until: Optional[str] = None
    consensus_method: Optional[int] = None
    network_status_version: Optional[str] = None
    vote_status: Optional[str] = None


@dataclass(frozen=True)
class ConsensusRelay:
    relay_id: str
    nickname: str
    flags: Set[str]
    bw: int

    address: Optional[str] = None
    orport: Optional[int] = None
    dirport: Optional[int] = None
    published: Optional[str] = None  # "YYYY-MM-DD HH:MM:SS"

    or_addresses: Tuple[str, ...] = ()
    version: Optional[str] = None
    protocols: Optional[str] = None
    exit_policy: Optional[str] = None
    ed25519: Optional[str] = None


@dataclass
class RelayPools:
    guards: List[ConsensusRelay]
    middles: List[ConsensusRelay]
    exits: List[ConsensusRelay]


# ============================================================
# Helpers
# ============================================================

def _try_int(x: str) -> Optional[int]:
    try:
        return int(x)
    except Exception:
        return None


def identity_b64_to_hex(identity_b64: str) -> str:
    """
    Optional: convert base64 identity digest (from r-line) to hex fingerprint.
    If decoding fails, returns the input unchanged.
    """
    try:
        pad = "=" * ((4 - (len(identity_b64) % 4)) % 4)
        raw = base64.b64decode(identity_b64 + pad)
        return raw.hex().upper()
    except Exception:
        return identity_b64


def _parse_bandwidth_from_w_line(line: str) -> Optional[int]:
    # Example: "w Bandwidth=81000"
    # or:      "w Bandwidth=0 Unmeasured=1"
    for tok in line.split():
        if tok.startswith("Bandwidth="):
            return _try_int(tok.split("=", 1)[1])
    return None


def _parse_r_line(parts: List[str]) -> Dict[str, Optional[str]]:
    """
    Parse consensus r-line.

    Observed format:
      r nickname identity_b64 descriptor_b64 YYYY-MM-DD HH:MM:SS IP ORPort DirPort
    """
    nickname = parts[1] if len(parts) > 1 else "UNKNOWN"
    identity = parts[2] if len(parts) > 2 else f"ID_{nickname}"

    published = None
    if len(parts) > 5:
        published = f"{parts[4]} {parts[5]}"

    address = parts[6] if len(parts) > 6 else None
    orport = _try_int(parts[7]) if len(parts) > 7 else None
    dirport = _try_int(parts[8]) if len(parts) > 8 else None

    return {
        "nickname": nickname,
        "relay_id": identity,
        "published": published,
        "address": address,
        "orport": orport,
        "dirport": dirport,
    }


# ============================================================
# Consensus Header Parsing
# ============================================================

def parse_consensus_meta(consensus_path: str) -> ConsensusMeta:
    """
    Parse header portion of consensus (until first 'r ' line).
    """
    valid_after = None
    fresh_until = None
    valid_until = None
    consensus_method = None
    network_status_version = None
    vote_status = None

    with open(consensus_path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("r "):
                break

            if line.startswith("valid-after "):
                valid_after = line[len("valid-after "):]
            elif line.startswith("fresh-until "):
                fresh_until = line[len("fresh-until "):]
            elif line.startswith("valid-until "):
                valid_until = line[len("valid-until "):]
            elif line.startswith("consensus-method "):
                parts = line.split()
                consensus_method = _try_int(parts[1]) if len(parts) > 1 else None
            elif line.startswith("network-status-version "):
                parts = line.split(maxsplit=1)
                network_status_version = parts[1] if len(parts) > 1 else None
            elif line.startswith("vote-status "):
                parts = line.split(maxsplit=1)
                vote_status = parts[1] if len(parts) > 1 else None

    return ConsensusMeta(
        valid_after=valid_after,
        fresh_until=fresh_until,
        valid_until=valid_until,
        consensus_method=consensus_method,
        network_status_version=network_status_version,
        vote_status=vote_status,
    )


# ============================================================
# Streaming Relay Parsing
# ============================================================

def iter_consensus_relays(
    consensus_path: str,
    require_flags: Optional[Set[str]] = None,
    forbid_flags: Optional[Set[str]] = None,
    min_bw: int = 1,
    convert_id_to_hex: bool = False,
) -> Iterable[ConsensusRelay]:
    """
    Streaming generator of relay records from consensus file.
    """
    require_flags = require_flags or set()
    forbid_flags = forbid_flags or set()

    current: Optional[Dict[str, object]] = None

    def finalize_current() -> Optional[ConsensusRelay]:
        nonlocal current
        if current is None:
            return None

        relay_id = current.get("relay_id")
        nickname = current.get("nickname")
        flags = current.get("flags")
        bw = current.get("bw")

        if not isinstance(relay_id, str) or not isinstance(nickname, str) or not isinstance(flags, set) or not isinstance(bw, int):
            return None

        if bw < min_bw:
            return None
        if require_flags and not require_flags.issubset(flags):
            return None
        if forbid_flags and (flags & forbid_flags):
            return None

        rid = identity_b64_to_hex(relay_id) if convert_id_to_hex else relay_id

        address = current.get("address") if isinstance(current.get("address"), str) else None
        published = current.get("published") if isinstance(current.get("published"), str) else None
        orport = current.get("orport") if isinstance(current.get("orport"), int) else None
        dirport = current.get("dirport") if isinstance(current.get("dirport"), int) else None

        or_addresses = current.get("or_addresses")
        if not isinstance(or_addresses, tuple):
            or_addresses = ()

        version = current.get("version") if isinstance(current.get("version"), str) else None
        protocols = current.get("protocols") if isinstance(current.get("protocols"), str) else None
        exit_policy = current.get("exit_policy") if isinstance(current.get("exit_policy"), str) else None
        ed25519 = current.get("ed25519") if isinstance(current.get("ed25519"), str) else None

        return ConsensusRelay(
            relay_id=rid,
            nickname=nickname,
            flags=set(flags),
            bw=bw,
            address=address,
            orport=orport,
            dirport=dirport,
            published=published,
            or_addresses=or_addresses,
            version=version,
            protocols=protocols,
            exit_policy=exit_policy,
            ed25519=ed25519,
        )

    with open(consensus_path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue

            if line.startswith("r "):
                relay = finalize_current()
                if relay is not None:
                    yield relay

                parts = line.split()
                parsed = _parse_r_line(parts)
                current = {
                    "relay_id": parsed["relay_id"],
                    "nickname": parsed["nickname"],
                    "published": parsed["published"],
                    "address": parsed["address"],
                    "orport": parsed["orport"],
                    "dirport": parsed["dirport"],
                    "flags": set(),
                    "bw": None,
                    "or_addresses": tuple(),
                    "version": None,
                    "protocols": None,
                    "exit_policy": None,
                    "ed25519": None,
                }

            elif current is None:
                continue  # still in header

            elif line.startswith("s "):
                current["flags"] = set(line.split()[1:])

            elif line.startswith("w "):
                bw = _parse_bandwidth_from_w_line(line)
                if bw is not None:
                    current["bw"] = bw

            elif line.startswith("a "):
                addr = line[2:].strip()
                existing = current.get("or_addresses")
                if isinstance(existing, tuple):
                    current["or_addresses"] = existing + (addr,)
                else:
                    current["or_addresses"] = (addr,)

            elif line.startswith("v "):
                current["version"] = line[2:].strip()

            elif line.startswith("pr "):
                current["protocols"] = line[3:].strip()

            elif line.startswith("p "):
                current["exit_policy"] = line[2:].strip()

            elif line.startswith("id "):
                current["ed25519"] = line[3:].strip()

        relay = finalize_current()
        if relay is not None:
            yield relay


# ============================================================
# Pool building
# ============================================================

def build_pools_from_consensus(
    consensus_path: str,
    usable_only: bool = True,
    min_bw: int = 1,
    include_exits: bool = True,
    convert_id_to_hex: bool = False,
) -> RelayPools:
    """
    Build guard/middle/exit pools from a consensus.
    """
    require = {"Running", "Valid"} if usable_only else set()
    forbid: Set[str] = set()

    guards: List[ConsensusRelay] = []
    exits: List[ConsensusRelay] = []
    middles: List[ConsensusRelay] = []

    for relay in iter_consensus_relays(
        consensus_path=consensus_path,
        require_flags=require,
        forbid_flags=forbid,
        min_bw=min_bw,
        convert_id_to_hex=convert_id_to_hex,
    ):
        is_guard = "Guard" in relay.flags
        is_exit = "Exit" in relay.flags and "BadExit" not in relay.flags

        middles.append(relay)  # all usable relays are middle-eligible
        if is_guard:
            guards.append(relay)
        if include_exits and is_exit:
            exits.append(relay)

    if not guards:
        raise ValueError("No guard relays found after filtering.")
    if include_exits and not exits:
        raise ValueError("No exit relays found after filtering.")
    if not middles:
        raise ValueError("No middle relays found after filtering.")

    return RelayPools(guards=guards, middles=middles, exits=exits)


# ============================================================
# Downscaling / Sampling
# ============================================================

def weighted_sample_without_replacement(
    items: Sequence[ConsensusRelay],
    k: int,
    rng: random.Random,
) -> List[ConsensusRelay]:
    if k >= len(items):
        return list(items)
    if k <= 0:
        return []

    pool = list(items)
    chosen: List[ConsensusRelay] = []

    for _ in range(k):
        weights = [max(1, r.bw) for r in pool]
        pick = rng.choices(pool, weights=weights, k=1)[0]
        chosen.append(pick)
        pool.remove(pick)

    return chosen


def downscale_pools(
    pools: RelayPools,
    num_guards: int,
    num_middles: int,
    num_exits: int,
    seed: Optional[int] = None,
    weighted: bool = True,
) -> RelayPools:
    rng = random.Random(seed)

    def sample(pool: List[ConsensusRelay], k: int) -> List[ConsensusRelay]:
        if k <= 0:
            return []
        if k >= len(pool):
            return list(pool)
        if not weighted:
            return rng.sample(pool, k)
        return weighted_sample_without_replacement(pool, k, rng)

    guards = sample(pools.guards, num_guards)
    middles = sample(pools.middles, num_middles)
    exits = sample(pools.exits, num_exits)

    if not guards:
        raise ValueError("Downscaling produced 0 guards.")
    if not middles:
        raise ValueError("Downscaling produced 0 middles.")
    if not exits:
        raise ValueError("Downscaling produced 0 exits.")

    return RelayPools(guards=guards, middles=middles, exits=exits)


# ============================================================
# Weight tables for fast selection
# ============================================================

def build_weight_table(relays: Sequence[ConsensusRelay]) -> Tuple[List[ConsensusRelay], List[int]]:
    population = list(relays)
    weights = [max(1, r.bw) for r in population]
    return population, weights


def summarize_pools(pools: RelayPools) -> Dict[str, int]:
    return {"guards": len(pools.guards), "middles": len(pools.middles), "exits": len(pools.exits)}

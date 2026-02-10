### New Environment
```shell
source sim-env/bin/activate
```

### Downloading Consensus Files 
```shell
curl -O https://collector.torproject.org/recent/relay-descriptors/consensuses/2026-02-09-00-00-00-consensus
```
Renamed to `consensus-2_9_26.txt`

---

# Tor Consensus Parser (tor_consensus.py) + Tester

## What this is
This parses a Tor **network-status consensus** file (downloaded from CollecTor) and turns it into usable relay lists:
- Guards
- Middles
- Exits

It also supports “downscaling” (shrinking) the relay lists to a smaller experiment size.

## Files
- `tor_consensus.py` — parser + pool builder + downscaler
- `test_consensus.py` (or `test_parser.py`) — quick test script to confirm parsing works
- `data/consensus/consensus-2_9_26.txt` — your downloaded consensus file

## How to run the tester
From your project folder:

```bash
python3 test_consensus.py
```
`
What “success” looks like
You should see:
- Consensus meta printed (valid-after, etc.)
- Non-zero counts for guards/middles/exits 
- Example relay objects printed

---
# Vanilla Tor (consensus-driven) Simulator
```shell 
 python3 vanilla-tor.py --consensus data/consensus/consensus-2_9_26.txt --usable_only
```

### What it does 
- Loads a Tor consensus file (real relay list + bandwidth weights)
- Builds relay pools:
  - Guards: relays with the Guard flag 
  - Middles: all usable relays 
  - Exits: relays with the Exit flag (excluding BadExit)
- Simulates many clients building circuits:
  - Guard → Middle → Exit 
  - Relay selection is bandwidth-weighted 
  - Each client keeps the same guard for multiple circuits (“persistent guard”)

### What you should see
- Progress prints every ~10% of the run:
```aiignore

[t=0] avg circuit bottleneck weight = ...
[t=20] ...
```
- Two plots:
  - Average circuit bottleneck over time
  - Top selected relays (by consensus weight)
- A summary at the end:
  - consensus path 
  - clients, steps, guard lifetime 
  - relay set sizes (guards/middles/exits)
  - final average bottleneck weight


### NOTES: 
- Bandwidth is a consensus weight, not `Mbps`. 
- `--usable_only` filters relays to those marked `Running` + `Valid`.
- We use consensus bandwidth weights to drive Tor-like relay selection. Any ‘bottleneck’ values we compute 
are in weight units and only represent relative circuit quality, not real throughput.
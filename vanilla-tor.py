import random
import matplotlib.pyplot as plt
from statistics import median
from collections import OrderedDict
import csv
import os


# ============================================================
# Relay + Client + Authority Classes
# ============================================================

relay_dict = OrderedDict()


class Relay:
    """
    Represents a Tor relay.

    Bandwidths are in Mbps.
    """
    def __init__(self, relay_id, actual_bandwidth, role):
        self.id = relay_id
        self.actual_bandwidth = actual_bandwidth
        self.role = role

        # Initial "reported bandwidth" could have some noise.
        # (In real Tor, relays self-report and authorities measure. We keep it simple.)
        self.reported_bandwidth = actual_bandwidth * random.uniform(0.8, 1.2)


class Client:
    """
    A Tor client that builds circuits and measures bottleneck bandwidth.
    """

    def __init__(self, client_id, guard_lifetime=30):
        self.id = client_id

        # One persistent guard that refreshes after guard_lifetime circuits.
        self.guard_lifetime = guard_lifetime
        self.guard_in_use = None
        self.guard_uses_left = 0

    def _weighted_pick(self, candidates_dict):
        """
        Weighted random relay selection given:
          {relay_id: weight}
        """
        return random.choices(
            population=list(candidates_dict.keys()),
            weights=list(candidates_dict.values()),
            k=1
        )[0]

    def select_circuit(self, authority, relay_dict):
        """
        Select a (guard, middle, exit) circuit using bandwidth-weighted selection,
        with a persistent entry guard.
        """

        selected_ids = set()
        circuit = []

        # -------- Pick Guard (persistent) --------
        if self.guard_in_use is None or self.guard_uses_left <= 0:
            guard_candidates = {
                rid: authority.perceived_bandwidths[rid]["guard"]
                for rid in authority.perceived_bandwidths
                if relay_dict[rid].role == "guard"
            }
            if not guard_candidates:
                raise ValueError("No guard relays available!")

            chosen_guard_id = self._weighted_pick(guard_candidates)
            self.guard_in_use = chosen_guard_id
            self.guard_uses_left = self.guard_lifetime

        guard_id = self.guard_in_use
        self.guard_uses_left -= 1
        selected_ids.add(guard_id)
        circuit.append(relay_dict[guard_id])

        # -------- Pick Middle --------
        middle_candidates = {
            rid: authority.perceived_bandwidths[rid]["middle"]
            for rid in authority.perceived_bandwidths
            if relay_dict[rid].role == "middle" and rid not in selected_ids
        }
        if not middle_candidates:
            raise ValueError("No middle relays available!")

        middle_id = self._weighted_pick(middle_candidates)
        selected_ids.add(middle_id)
        circuit.append(relay_dict[middle_id])

        # -------- Pick Exit --------
        exit_candidates = {
            rid: authority.perceived_bandwidths[rid]["exit"]
            for rid in authority.perceived_bandwidths
            if relay_dict[rid].role == "exit" and rid not in selected_ids
        }
        if not exit_candidates:
            raise ValueError("No exit relays available!")

        exit_id = self._weighted_pick(exit_candidates)
        selected_ids.add(exit_id)
        circuit.append(relay_dict[exit_id])

        return circuit

    def measure_bandwidth(self, circuit):
        """
        Circuit bandwidth = bottleneck relay bandwidth (min actual bandwidth).
        """
        return min(r.actual_bandwidth for r in circuit)

    def report_bandwidth(self, circuit, measured_bandwidth):
        """
        Honest report: each relay in circuit gets the same bottleneck measurement.
        """
        roles = ["guard", "middle", "exit"]
        reports = []

        for i, relay in enumerate(circuit):
            reports.append({
                "relay_id": relay.id,
                "reported_bandwidth": measured_bandwidth,
                "position": roles[i]
            })

        return reports


class BandwidthAuthority:
    """
    Maintains perceived bandwidth per relay (by role) based on recent reports.

    We use median(last N reports) as your original simulator does.
    """

    def __init__(self, relays):
        self.relay_reports = OrderedDict(
            (relay.id, {"guard": [], "middle": [], "exit": []})
            for relay in relays
        )

        self.perceived_bandwidths = OrderedDict(
            (relay.id, {
                "guard": relay.reported_bandwidth,
                "middle": relay.reported_bandwidth,
                "exit": relay.reported_bandwidth
            })
            for relay in relays
        )

    def update_bandwidths(self, client_reports, max_history=10):
        """
        Incorporate client reports and update perceived bandwidths.
        """
        for report in client_reports:
            rid = report["relay_id"]
            role = report["position"]
            bw = report["reported_bandwidth"]

            self.relay_reports[rid][role].append(bw)

            if len(self.relay_reports[rid][role]) > max_history:
                self.relay_reports[rid][role].pop(0)

        # update perceived bw (median)
        for rid, role_reports in self.relay_reports.items():
            for role in ["guard", "middle", "exit"]:
                if role_reports[role]:
                    self.perceived_bandwidths[rid][role] = median(role_reports[role])


# ============================================================
# Data Saving
# ============================================================

def save_simulation_results(simulation_data, csv_file="vanilla_tor_results.csv"):
    """
    Save results to CSV.
    """
    file_exists = os.path.isfile(csv_file)

    fieldnames = list(simulation_data.keys())

    with open(csv_file, mode="a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(simulation_data)


# ============================================================
# Vanilla Tor Simulation
# ============================================================

def simulate_vanilla_tor(
    num_guard_relays=16,
    num_middle_relays=16,
    num_exit_relays=16,
    num_clients=200,
    time_steps=200,
    relay_bw_min=80,
    relay_bw_max=100,
    max_report_history=10,
    guard_lifetime=30,
    seed=None
):
    """
    Runs a vanilla Tor-like simulation:
      - Honest clients
      - Bandwidth-weighted relay selection
      - Persistent entry guards
      - Authority uses median(last N reports)
    """

    if seed is not None:
        random.seed(seed)

    # -------- Build relays --------
    global relay_dict
    relay_dict = OrderedDict()
    relays = []
    relay_id = 0

    roles = [
        ("guard", num_guard_relays),
        ("middle", num_middle_relays),
        ("exit", num_exit_relays),
    ]

    for role, count in roles:
        for _ in range(count):
            actual_bw = random.uniform(relay_bw_min, relay_bw_max)
            r = Relay(relay_id, actual_bw, role)
            relays.append(r)
            relay_dict[relay_id] = r
            relay_id += 1

    authority = BandwidthAuthority(relays)

    # -------- Build clients --------
    clients = [Client(i, guard_lifetime=guard_lifetime) for i in range(num_clients)]

    # Track perceived bandwidth over time
    bw_over_time = OrderedDict((r.id, []) for r in relays)

    # Track circuit bandwidth per time step
    avg_circuit_bw_per_step = []

    # Track how often each relay is chosen
    selection_count = OrderedDict((r.id, 0) for r in relays)

    # -------- Simulation loop --------
    for t in range(time_steps):
        client_reports = []
        circuit_bandwidths = []

        for c in clients:
            circuit = c.select_circuit(authority, relay_dict)
            measured_bw = c.measure_bandwidth(circuit)
            circuit_bandwidths.append(measured_bw)

            reports = c.report_bandwidth(circuit, measured_bw)
            client_reports.extend(reports)

            # count relay usage
            for relay in circuit:
                selection_count[relay.id] += 1

        authority.update_bandwidths(client_reports, max_history=max_report_history)

        for r in relays:
            bw_over_time[r.id].append(authority.perceived_bandwidths[r.id][r.role])

        avg_circuit_bw_per_step.append(sum(circuit_bandwidths) / len(circuit_bandwidths))

        if t % max(1, time_steps // 10) == 0:
            print(f"[Time Step {t}] avg circuit bw = {avg_circuit_bw_per_step[-1]:.2f} Mbps")

    # -------- Results summary --------
    guard_bws = [authority.perceived_bandwidths[r.id]["guard"] for r in relays]
    middle_bws = [authority.perceived_bandwidths[r.id]["middle"] for r in relays]
    exit_bws = [authority.perceived_bandwidths[r.id]["exit"] for r in relays]

    simulation_data = OrderedDict([
        ("num_clients", num_clients),
        ("num_guard_relays", num_guard_relays),
        ("num_middle_relays", num_middle_relays),
        ("num_exit_relays", num_exit_relays),
        ("time_steps", time_steps),
        ("guard_lifetime", guard_lifetime),
        ("max_report_history", max_report_history),
        ("relay_bw_min", relay_bw_min),
        ("relay_bw_max", relay_bw_max),
        ("median_guard_perceived_bw", median(guard_bws)),
        ("median_middle_perceived_bw", median(middle_bws)),
        ("median_exit_perceived_bw", median(exit_bws)),
        ("final_avg_circuit_bw", avg_circuit_bw_per_step[-1]),
    ])

    save_simulation_results(simulation_data)

    # ============================================================
    # PLOTS
    # ============================================================

    # ---- Plot avg circuit bw over time ----
    plt.figure(figsize=(12, 6))
    plt.plot(range(time_steps), avg_circuit_bw_per_step, linewidth=2)
    plt.xlabel("Time Steps")
    plt.ylabel("Average Circuit Bottleneck Bandwidth (Mbps)")
    plt.title("Vanilla Tor Simulation: Average Circuit Bandwidth Over Time")
    plt.grid(True)
    plt.tight_layout()
    plt.show()

    # ---- Plot perceived bandwidth over time for a few relays ----
    plt.figure(figsize=(12, 6))

    # Pick a few relays to show
    sample_relays = random.sample(list(relay_dict.keys()), min(6, len(relay_dict)))
    for rid in sample_relays:
        plt.plot(range(time_steps), bw_over_time[rid], linewidth=1.5, label=f"Relay {rid} ({relay_dict[rid].role})")

    plt.xlabel("Time Steps")
    plt.ylabel("Perceived Bandwidth (Mbps)")
    plt.title("Perceived Bandwidth Over Time (Sample Relays)")
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.show()

    # ---- Plot relay selection frequency ----
    plt.figure(figsize=(12, 6))
    # Show top 15 most-selected relays
    top_relays = sorted(selection_count.items(), key=lambda x: x[1], reverse=True)[:15]
    plt.bar([str(rid) for rid, _ in top_relays], [cnt for _, cnt in top_relays])
    plt.xlabel("Relay ID")
    plt.ylabel("Times Selected")
    plt.title("Most Frequently Selected Relays (Vanilla Tor Bandwidth Weighting)")
    plt.grid(True, axis="y")
    plt.tight_layout()
    plt.show()

    return simulation_data


# ============================================================
# Run the Vanilla Simulation
# ============================================================

if __name__ == "__main__":
    simulate_vanilla_tor(
        num_guard_relays=16,
        num_middle_relays=16,
        num_exit_relays=16,
        num_clients=200,
        time_steps=200,
        relay_bw_min=80,
        relay_bw_max=100,
        max_report_history=10,
        guard_lifetime=30,
        seed=1
    )
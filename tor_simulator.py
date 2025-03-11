import random
import matplotlib.pyplot as plt
from statistics import median
import csv
import os
from collections import OrderedDict

# Global relay dictionary for easy lookup using OrderedDict
relay_dict = OrderedDict()

class Relay:
    """
    Represents a relay in the network with specific characteristics.
    All bandwidth values are now in Mbps.
    """
    def __init__(self, relay_id, actual_bandwidth, role, is_malicious=False):
        """
        Initialize a Relay object with specified characteristics.
        """
        self.id = relay_id
        self.actual_bandwidth = actual_bandwidth  # in Mbps
        self.role = role
        self.is_malicious = is_malicious
        self.reported_bandwidth = actual_bandwidth * random.uniform(0.8, 1.2)  # in Mbps

class Client:
    """
    Represents a client that forms circuits, measures bandwidth, and reports it to the authority.
    """
    def __init__(self, client_id, target_relays, is_malicious=False, malicious_behavior='random'):
        self.id = client_id
        self.is_malicious = is_malicious
        self.target_relays = target_relays
        self.malicious_behavior = malicious_behavior

    def select_circuit(self, authority, relay_dict):
        """
        Selects a circuit consisting of a guard, middle, and exit relay without duplicates.
        """
        circuit = []
        selected_relay_ids = set()  # Track relays already chosen

        for role in ['guard', 'middle', 'exit']:
            if role == 'guard':
                possible_roles = ['guard']
            elif role == 'exit':
                possible_roles = ['exit']
            else:
                possible_roles = ['middle']

            # Extract the weight for the current role from the nested perceived_bandwidths
            available_relays = {
                relay_id: authority.perceived_bandwidths[relay_id][role]
                for relay_id in authority.perceived_bandwidths.keys()
                if relay_dict[relay_id].role in possible_roles and relay_id not in selected_relay_ids
            }

            if not available_relays:
                raise ValueError(f"No available {role} relays for circuit selection!")

            relay_id = random.choices(
                population=list(available_relays.keys()),
                weights=list(available_relays.values()),
                k=1
            )[0]

            selected_relay_ids.add(relay_id)
            relay = relay_dict[relay_id]
            circuit.append(relay)

        return circuit

    def measure_bandwidth(self, circuit):
        """
        Measures the bandwidth of the selected circuit by finding the bottleneck bandwidth.
        """
        actual_bandwidths = [relay.actual_bandwidth for relay in circuit]
        return min(actual_bandwidths)

    def report_bandwidth(self, circuit, measured_bandwidth):
        """
        Generates bandwidth reports for each relay in the circuit, tracking their position.
        """
        reports = []
        max_bandwidth_in_circuit = max([relay.actual_bandwidth for relay in circuit])
        min_bandwidth_in_circuit = min([relay.actual_bandwidth for relay in circuit])
        roles = ['guard', 'middle', 'exit']  # Define order

        for idx, relay in enumerate(circuit):
            if self.is_malicious and relay.id in self.target_relays:
                if self.malicious_behavior == 'over_report':
                    reported_bw = 2 * max_bandwidth_in_circuit
                elif self.malicious_behavior == 'bad_mouth':
                    reported_bw = 0.5 * min_bandwidth_in_circuit
                elif self.malicious_behavior == 'random':
                    reported_bw = 2 * max_bandwidth_in_circuit if random.choice([True, False]) else 0.5 * min_bandwidth_in_circuit
                else:
                    reported_bw = measured_bandwidth
            else:
                reported_bw = measured_bandwidth

            reports.append({
                'relay_id': relay.id,
                'reported_bandwidth': reported_bw,
                'position': roles[idx]  # Track position in circuit
            })

            # Debug print: Report details for each relay
            print(f"[Report Bandwidth] Relay ID {relay.id}, Position: {roles[idx]}, "
              f"Reported BW: {reported_bw:.2f} Mbps, Measured BW: {measured_bandwidth:.2f} Mbps")
        return reports

class BandwidthAuthority:
    """
    Manages relay perceived bandwidths based on recent client reports.
    """
    def __init__(self, relays):
        # Use OrderedDict to maintain the order of relay IDs
        self.relay_reports = OrderedDict((relay.id, {'guard': [], 'middle': [], 'exit': []}) for relay in relays)
        self.perceived_bandwidths = OrderedDict(
            (relay.id, {'guard': relay.reported_bandwidth,
                        'middle': relay.reported_bandwidth,
                        'exit': relay.reported_bandwidth})
            for relay in relays
        )

    def update_bandwidths(self, client_reports):
        """
        Updates the perceived bandwidths of relays based on the latest client reports.
        Each relay has separate bandwidth tracking for its role (guard, middle, exit).
        """
        for report in client_reports:
            relay_id = report['relay_id']
            reported_bw = report['reported_bandwidth']
            position = report['position']  # Track relay role (guard/middle/exit)

            # Append report to the appropriate list
            self.relay_reports[relay_id][position].append(reported_bw)
            if len(self.relay_reports[relay_id][position]) > MAX_REPORT_HISTORY:
                self.relay_reports[relay_id][position].pop(0)

        # Update perceived bandwidths using the median for each position
        for relay_id, role_reports in self.relay_reports.items():
            for role in ['guard', 'middle', 'exit']:
                if role_reports[role]:
                    self.perceived_bandwidths[relay_id][role] = median(role_reports[role])

                    # Debug print: For a few relays, display updated median
                    if relay_id < 3:  # For example, print for relay ids 0,1,2
                        print(f"[Update Bandwidths] Relay ID {relay_id}, Role: {role}, "
                          f"Median BW: {self.perceived_bandwidths[relay_id][role]:.2f} Mbps")

def track_and_save_simulation_results(simulation_data, csv_file="simulation_results.csv"):
    """
    Saves the simulation results to a CSV file, creating the file if it doesn't exist.
    """
    file_exists = os.path.isfile(csv_file)
    fieldnames = [
        "num_clients", "num_guard_relays", "num_middle_relays", "num_exit_relays",
        "malicious_client_fraction", "time_steps", "malicious_behavior",
        "percent_circuits_with_both_malicious_relays",
        "median_guard_bandwidth", "median_middle_bandwidth", "median_exit_bandwidth"
    ]

    with open(csv_file, mode="a", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(simulation_data)

def simulate_network(num_guard_relays, num_middle_relays, num_exit_relays, num_clients,
                     malicious_client_fraction, time_steps, malicious_behavior='random'):
    """
    Simulates the network operation over a specified number of time steps.
    """
    relays = []
    relay_id = 0
    roles = [('guard', num_guard_relays),
             ('middle', num_middle_relays),
             ('exit', num_exit_relays)]
    global relay_dict
    relay_dict = OrderedDict()

    # Create relays for each role
    for role, num_relays in roles:
        for _ in range(num_relays):
            actual_bw = random.uniform(RELAY_BW_MIN, RELAY_BW_MAX)
            relay = Relay(relay_id, actual_bw, role)
            relays.append(relay)
            relay_dict[relay_id] = relay
            relay_id += 1

    guard_relays = [relay.id for relay in relays if relay.role == 'guard']
    exit_relays = [relay.id for relay in relays if relay.role == 'exit']

    # Select target relays based on configuration
    if NUM_TARGET_GUARD_RELAYS > len(guard_relays):
        target_guard_relays = guard_relays
    else:
        target_guard_relays = random.sample(guard_relays, NUM_TARGET_GUARD_RELAYS)
    if NUM_TARGET_EXIT_RELAYS > len(exit_relays):
        target_exit_relays = exit_relays
    else:
        target_exit_relays = random.sample(exit_relays, NUM_TARGET_EXIT_RELAYS)
    target_relays = target_guard_relays + target_exit_relays

    print(f"Target Guard Relay IDs: {target_guard_relays}")
    print(f"Target Exit Relay IDs: {target_exit_relays}")

    clients = []
    num_malicious_clients = int(num_clients * malicious_client_fraction)
    for i in range(num_clients):
        is_malicious = i < num_malicious_clients
        client = Client(i, target_relays, is_malicious, malicious_behavior)
        clients.append(client)

    authority = BandwidthAuthority(relays)
    bandwidth_over_time = OrderedDict((relay.id, []) for relay in relays)

    total_circuits = 0
    circuits_with_both_malicious_relays = 0
    percentage_over_time = []

    for t in range(time_steps):
        client_reports = []
        for client in clients:
            circuit = client.select_circuit(authority, relay_dict)
            measured_bandwidth = client.measure_bandwidth(circuit)
            reports = client.report_bandwidth(circuit, measured_bandwidth)
            client_reports.extend(reports)
            total_circuits += 1
            circuit_relay_ids = [relay.id for relay in circuit]
            if any(r in circuit_relay_ids for r in target_guard_relays) and \
               any(r in circuit_relay_ids for r in target_exit_relays):
                circuits_with_both_malicious_relays += 1

        authority.update_bandwidths(client_reports)
        for relay in relays:
            # Append the bandwidth corresponding to the relay's actual role
            bandwidth_over_time[relay.id].append(authority.perceived_bandwidths[relay.id][relay.role])
        current_percent = (circuits_with_both_malicious_relays / total_circuits) * 100 if total_circuits > 0 else 0
        percentage_over_time.append(current_percent)

        # Debug: Print overall percentage at the current time step
        print(f"[Time Step {t}] Percent circuits with both targeted relays: {current_percent:.2f}%")

    percent_circuits_with_both_malicious_relays = (circuits_with_both_malicious_relays / total_circuits) * 100 if total_circuits > 0 else 0

    simulation_data = OrderedDict([
        ("num_clients", num_clients),
        ("num_guard_relays", num_guard_relays),
        ("num_middle_relays", num_middle_relays),
        ("num_exit_relays", num_exit_relays),
        ("malicious_client_fraction", malicious_client_fraction),
        ("time_steps", time_steps),
        ("malicious_behavior", malicious_behavior),
        ("percent_circuits_with_both_malicious_relays", percent_circuits_with_both_malicious_relays),
        ("median_guard_bandwidth", median([bw['guard'] for bw in authority.perceived_bandwidths.values()])),
        ("median_middle_bandwidth", median([bw['middle'] for bw in authority.perceived_bandwidths.values()])),
        ("median_exit_bandwidth", median([bw['exit'] for bw in authority.perceived_bandwidths.values()]))
    ])

    track_and_save_simulation_results(simulation_data)

    plt.figure(figsize=(14, 8))

    # Plot all targeted guard relays with bold solid lines
    guard_colors = ['red', 'magenta', 'brown', 'darkred']  # Extend if needed
    for i, relay_id in enumerate(target_guard_relays):
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Target Guard Relay {relay_id} (Mbps)',
            linewidth=2,
            color=guard_colors[i % len(guard_colors)]
        )

    # Plot all targeted exit relays with bold solid lines
    exit_colors = ['orange', 'gold', 'coral', 'darkorange']  # Extend if needed
    for i, relay_id in enumerate(target_exit_relays):
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Target Exit Relay {relay_id} (Mbps)',
            linewidth=2,
            color=exit_colors[i % len(exit_colors)]
        )

    # Plot a few non-targeted relays using a distinct style (dashed lines, gray)
    non_target_relays = [relay.id for relay in relays if relay.id not in target_relays]
    selected_non_target_relays = random.sample(non_target_relays, min(3, len(non_target_relays)))
    for idx, relay_id in enumerate(selected_non_target_relays):
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Non-Targeted Relay {relay_id} (Mbps)',
            linestyle='--',
            linewidth=1,
            color='gray',
            alpha=0.7
        )

    plt.xlabel('Time Steps')
    plt.ylabel('Perceived Bandwidth (Mbps)')
    plt.title(f'Relay Perceived Bandwidth Over Time ({malicious_behavior.capitalize()} Attack)')
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.show()



    # Plot percentage of circuits with both targeted relays over time
    plt.figure(figsize=(14, 8))
    plt.plot(range(time_steps), percentage_over_time, label='Percentage of Circuits with Both Targeted Relays', linewidth=2, color="blue")
    plt.xlabel('Time Steps')
    plt.ylabel('Percentage of Circuits with Both Targeted Relays (%)')
    plt.title('Percentage of Circuits Passing Through Both Targeted Relays Over Time')
    plt.legend()
    plt.grid(True)
    plt.show()

# =========================
# Simulation Configuration
# =========================

# Relay configuration
RELAY_BW_MIN = 80    # Minimum actual bandwidth for a relay (in Mbps)
RELAY_BW_MAX = 100   # Maximum actual bandwidth for a relay (in Mbps)

# Network topology
NUM_GUARD_RELAYS = 16
NUM_MIDDLE_RELAYS = 16
NUM_EXIT_RELAYS = 16

# Client configuration
NUM_CLIENTS = 200
MALICIOUS_CLIENT_FRACTION = 0.0  # Fraction of clients that are malicious

# Simulation runtime
TIME_STEPS = 200
MALICIOUS_BEHAVIOR = 'over_report'  # Options: 'over_report', 'bad_mouth', or 'random'

# Target relay configuration
NUM_TARGET_GUARD_RELAYS = 2
NUM_TARGET_EXIT_RELAYS = 2

# Maximum number of historical reports to consider for median calculation
MAX_REPORT_HISTORY = 10

random.seed(1)
simulate_network(
    num_guard_relays=NUM_GUARD_RELAYS,
    num_middle_relays=NUM_MIDDLE_RELAYS,
    num_exit_relays=NUM_EXIT_RELAYS,
    num_clients=NUM_CLIENTS,
    malicious_client_fraction=MALICIOUS_CLIENT_FRACTION,
    time_steps=TIME_STEPS,
    malicious_behavior=MALICIOUS_BEHAVIOR
)

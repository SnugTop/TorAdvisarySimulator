import random   
import matplotlib.pyplot as plt  
from statistics import median, mean, stdev  
import csv 
import os 
from collections import OrderedDict  

relay_dict = OrderedDict()

class Relay:
    """
    Represents a relay in the network with specific characteristics.
    All bandwidth values are in Mbps.
    """
    def __init__(self, relay_id, actual_bandwidth, role, is_malicious=False):
        """
        Initialize a Relay object.
        - relay_id: Unique identifier for the relay.
        - actual_bandwidth: The true capacity of the relay (in Mbps).
        - role: The role of the relay (e.g., guard, middle, exit).
        - is_malicious: Boolean flag indicating if the relay is malicious (default False).
        """
        self.id = relay_id  # Assign the relay's unique ID.
        self.actual_bandwidth = actual_bandwidth  # Store the true bandwidth.
        self.role = role  # Assign the role (guard, middle, or exit).
        self.is_malicious = is_malicious  # Mark whether this relay is malicious.
        # Compute an initial reported bandwidth by applying a random noise factor (between 80% and 120%).
        self.reported_bandwidth = actual_bandwidth * random.uniform(0.8, 1.2)

class Client:
    """
    Represents a client that forms circuits (paths through relays), measures the bandwidth,
    and reports those measurements to the BandwidthAuthority.
    """
    def __init__(self, client_id, target_relays, is_malicious=False, malicious_behavior='random'):
        self.id = client_id  # Unique identifier for the client.
        self.is_malicious = is_malicious  # Indicates if the client may manipulate reports.
        self.target_relays = target_relays  # List of relay IDs that are targeted for malicious manipulation.
        self.malicious_behavior = malicious_behavior  # Specifies the type of malicious behavior.

    def select_circuit(self, authority, relay_dict):
        """
        Selects a circuit consisting of a guard, middle, and exit relay.
        Malicious clients will only pick from their targeted relays (except for middle relays).
        """
        circuit = []
        selected_relay_ids = set()  # Track relays already chosen

        for role in ['guard', 'middle', 'exit']:
            available_relays = {}  # Initialize available_relays for this role
            
            # Determine the allowed roles for the current circuit position.
            if role == 'guard':
                possible_roles = ['guard']
            elif role == 'exit':
                possible_roles = ['exit']
            else:
                possible_roles = ['middle']

            # Malicious clients select from targeted relays for guard/exit, but from all for middle.
            if self.is_malicious:
                if role == 'middle':  # For middle, choose from all available middle relays.
                    available_relays = {
                        relay_id: authority.perceived_bandwidths[relay_id][role]
                        for relay_id in authority.perceived_bandwidths.keys()
                        if relay_dict[relay_id].role in possible_roles and relay_id not in selected_relay_ids
                    }
                else:  # For guard and exit, choose only from targeted relays.
                    available_relays = {
                        relay_id: authority.perceived_bandwidths[relay_id][role]
                        for relay_id in self.target_relays
                        if relay_dict[relay_id].role in possible_roles and relay_id not in selected_relay_ids
                    }
            else:
                # Honest clients choose from all relays based on perceived bandwidth.
                available_relays = {
                    relay_id: authority.perceived_bandwidths[relay_id][role]
                    for relay_id in authority.perceived_bandwidths.keys()
                    if relay_dict[relay_id].role in possible_roles and relay_id not in selected_relay_ids
                }

            if not available_relays:
                raise ValueError(f"No available {role} relays for circuit selection!")

            # Select a relay using weighted random choice.
            relay_id = random.choices(
                population=list(available_relays.keys()),
                weights=list(available_relays.values()),
                k=1
            )[0]

            selected_relay_ids.add(relay_id)
            circuit.append(relay_dict[relay_id])

        return circuit

    def measure_bandwidth(self, circuit):
        """
        Measures the circuit's bandwidth by computing the bottleneck.
        The bottleneck is defined as the minimum actual bandwidth among the relays in the circuit.
        """
        actual_bandwidths = [relay.actual_bandwidth for relay in circuit]  # Gather actual bandwidths.
        return min(actual_bandwidths)  # Return the smallest value (bottleneck).

    def report_bandwidth(self, circuit, measured_bandwidth):
        """
        Generates and returns bandwidth reports for each relay in the circuit.
        If the client is malicious and the relay is targeted, it may manipulate the reported value.
        """
        reports = []  # List to collect individual relay reports.
        # Calculate the maximum and minimum actual bandwidths within the circuit.
        max_bandwidth_in_circuit = max([relay.actual_bandwidth for relay in circuit])
        min_bandwidth_in_circuit = min([relay.actual_bandwidth for relay in circuit])
        roles = ['guard', 'middle', 'exit']  # Define the order corresponding to the circuit.

        for idx, relay in enumerate(circuit):
            # Check if the client is malicious and if this relay is among the target relays.
            if self.is_malicious and relay.id in self.target_relays:
                # Determine manipulation based on malicious behavior type.
                if self.malicious_behavior == 'over_report':
                    reported_bw = OVER_REPORT * max_bandwidth_in_circuit  # Over-report bandwidth.
                elif self.malicious_behavior == 'bad_mouth':
                    reported_bw = 0.5 * min_bandwidth_in_circuit  # Under-report bandwidth.
                elif self.malicious_behavior == 'random':
                    # Randomly choose between over-reporting or under-reporting.
                    reported_bw = 2 * max_bandwidth_in_circuit if random.choice([True, False]) else 0.5 * min_bandwidth_in_circuit
                else:
                    reported_bw = measured_bandwidth  # Default: use the measured value.
            else:
                # For honest clients or non-targeted relays, use the measured (bottleneck) bandwidth.
                reported_bw = measured_bandwidth

            # Create a report dictionary for the relay.
            reports.append({
                'relay_id': relay.id,
                'reported_bandwidth': reported_bw,
                'position': roles[idx]  # Position in the circuit (guard, middle, exit).
            })

            # Debug print to show the report details.
            print(f"[Report Bandwidth] Relay ID {relay.id}, Position: {roles[idx]}, "
                  f"Reported BW: {reported_bw:.2f} Mbps, Measured BW: {measured_bandwidth:.2f} Mbps")
        return reports  # Return the list of reports.

class BandwidthAuthority:
    """
    Manages the perceived bandwidth of each relay based on recent client reports.
    It maintains separate report histories and uses the median of recent reports to update the perceived bandwidth.
    """
    def __init__(self, relays):
        # Initialize an ordered dictionary to store recent reports for each relay per role.
        self.relay_reports = OrderedDict((relay.id, {'guard': [], 'middle': [], 'exit': []}) for relay in relays)
        # Initialize perceived bandwidths for each relay, setting each role's value to the relay's initial reported bandwidth.
        self.perceived_bandwidths = OrderedDict(
            (relay.id, {'guard': relay.reported_bandwidth,
                        'middle': relay.reported_bandwidth,
                        'exit': relay.reported_bandwidth})
            for relay in relays
        )

    def update_bandwidths(self, client_reports):
        """
        Updates perceived bandwidths using client reports.
        For each relay and each role, it maintains a sliding window of recent reports (limited by MAX_REPORT_HISTORY)
        and sets the perceived bandwidth to the median of these reports.
        """
        # Process each client report.
        for report in client_reports:
            relay_id = report['relay_id']
            reported_bw = report['reported_bandwidth']
            position = report['position']  # Role for which the report applies.

            # Append the report to the corresponding list.
            self.relay_reports[relay_id][position].append(reported_bw)
            # If the number of reports exceeds the history limit, remove the oldest one.
            if len(self.relay_reports[relay_id][position]) > MAX_REPORT_HISTORY:
                self.relay_reports[relay_id][position].pop(0)

        # Update the perceived bandwidth for each relay and role.
        for relay_id, role_reports in self.relay_reports.items():
            for role in ['guard', 'middle', 'exit']:
                if role_reports[role]:
                    # Use the median to update the perceived bandwidth (robust to outliers).
                    self.perceived_bandwidths[relay_id][role] = median(role_reports[role]) #change to max for sanity check
                    
                    # Debug print: Display the median for a few relays (IDs 0, 1, 2).
                    if relay_id < 3:
                        print(f"[Update Bandwidths] Relay ID {relay_id}, Role: {role}, "
                              f"Median BW: {self.perceived_bandwidths[relay_id][role]:.2f} Mbps")

def track_and_save_simulation_results(simulation_data, csv_file="simulation_results.csv"):
    """
    Saves the simulation results to a CSV file.
    If the file does not exist, it creates one and writes the header.
    """
    file_exists = os.path.isfile(csv_file)  # Check if the CSV file already exists.
    # Define the header fields for the CSV.
    fieldnames = [
        "num_clients", "num_guard_relays", "num_middle_relays", "num_exit_relays",
        "malicious_client_fraction", "time_steps", "malicious_behavior",
        "percent_circuits_with_both_malicious_relays",
        "median_guard_bandwidth", "median_middle_bandwidth", "median_exit_bandwidth"
    ]

    # Open the CSV file in append mode.
    with open(csv_file, mode="a", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        # If the file is new, write the header first.
        if not file_exists:
            writer.writeheader()
        writer.writerow(simulation_data)  # Write the simulation data row.

def simulate_network(num_guard_relays, num_middle_relays, num_exit_relays, num_clients,
                     malicious_client_fraction, time_steps, malicious_behavior='random'):
    """
    Simulates the network over a given number of time steps.
    This function sets up the network topology, creates relays and clients,
    and runs the simulation loop where circuits are formed and reports are collected.
    """
    relays = []  # List to hold all relay objects.
    relay_id = 0  # Counter to assign unique IDs to relays.
    # Define roles and the number of relays per role.
    roles = [('guard', num_guard_relays),
             ('middle', num_middle_relays),
             ('exit', num_exit_relays)]
    global relay_dict  # Use the global relay_dict for easy lookup.
    relay_dict = OrderedDict()

    # Create relay objects for each role.
    for role, num_relays in roles:
        for _ in range(num_relays):
            # Generate a random actual bandwidth between the configured minimum and maximum.
            actual_bw = random.uniform(RELAY_BW_MIN, RELAY_BW_MAX)
            relay = Relay(relay_id, actual_bw, role)
            relays.append(relay)
            relay_dict[relay_id] = relay  # Add the relay to the global lookup dictionary.
            relay_id += 1

    # Separate relay IDs for guard and exit roles (used for targeting).
    guard_relays = [relay.id for relay in relays if relay.role == 'guard']
    exit_relays = [relay.id for relay in relays if relay.role == 'exit']

    # Select targeted relays based on configuration.
    if NUM_TARGET_GUARD_RELAYS > len(guard_relays):
        target_guard_relays = guard_relays
    else:
        target_guard_relays = random.sample(guard_relays, NUM_TARGET_GUARD_RELAYS)
    if NUM_TARGET_EXIT_RELAYS > len(exit_relays):
        target_exit_relays = exit_relays
    else:
        target_exit_relays = random.sample(exit_relays, NUM_TARGET_EXIT_RELAYS)
    target_relays = target_guard_relays + target_exit_relays

    # Debug: Print targeted relay IDs.
    print(f"Target Guard Relay IDs: {target_guard_relays}")
    print(f"Target Exit Relay IDs: {target_exit_relays}")

    clients = []  # List to hold client objects.
    num_malicious_clients = int(num_clients * malicious_client_fraction)  # Determine how many clients are malicious.
    # Create client objects.
    for i in range(num_clients):
        is_malicious = i < num_malicious_clients  # The first few clients are malicious.
        client = Client(i, target_relays, is_malicious, malicious_behavior)
        clients.append(client)

    # Initialize the BandwidthAuthority with the created relays.
    authority = BandwidthAuthority(relays)
    # Dictionary to track how perceived bandwidth changes over time for each relay.
    bandwidth_over_time = OrderedDict((relay.id, []) for relay in relays)

    # NEW: Dictionary to count total reports per relay.
    report_counts = {relay.id: 0 for relay in relays}

    total_circuits = 0  # Counter for total circuits formed.
    circuits_with_both_malicious_relays = 0  # Count circuits that include both a targeted guard and exit relay.
    percentage_over_time = []  # List to track the percentage over time.

    # Main simulation loop over the defined number of time steps.
    for t in range(time_steps):
        client_reports = []  # Collect all client reports for this time step.
        for client in clients:
            circuit = client.select_circuit(authority, relay_dict)  # Client selects a circuit.
            measured_bandwidth = client.measure_bandwidth(circuit)  # Determine the circuit's bottleneck.
            reports = client.report_bandwidth(circuit, measured_bandwidth)  # Client generates reports.
            client_reports.extend(reports)  # Add the reports to the list.
            total_circuits += 1  # Increment total circuit counter.
            circuit_relay_ids = [relay.id for relay in circuit]
            # Check if this circuit contains both a targeted guard and a targeted exit relay.
            if any(r in circuit_relay_ids for r in target_guard_relays) and \
               any(r in circuit_relay_ids for r in target_exit_relays):
                circuits_with_both_malicious_relays += 1

            # NEW: Count reports for each relay.
            for report in reports:
                report_counts[report['relay_id']] += 1

        # Update the authority's perceived bandwidths based on the new reports.
        authority.update_bandwidths(client_reports)
        # Record the perceived bandwidth over time for each relay, based on its actual role.
        for relay in relays:
            bandwidth_over_time[relay.id].append(authority.perceived_bandwidths[relay.id][relay.role])
        # Calculate and store the current percentage of circuits with both targeted relays.
        current_percent = (circuits_with_both_malicious_relays / total_circuits) * 100 if total_circuits > 0 else 0
        percentage_over_time.append(current_percent)

        # Debug: Print the percentage for the current time step.
        print(f"[Time Step {t}] Percent circuits with both targeted relays: {current_percent:.2f}%")

    # Final calculation of the percentage of circuits with both targeted relays.
    percent_circuits_with_both_malicious_relays = (circuits_with_both_malicious_relays / total_circuits) * 100 if total_circuits > 0 else 0

    # NEW: Compute average number of reports per time step for each relay.
    per_relay_avg = {relay_id: count / time_steps for relay_id, count in report_counts.items()}
    overall_avg = mean(per_relay_avg.values())
    overall_std = stdev(per_relay_avg.values()) if len(per_relay_avg) > 1 else 0
    # Estimate new window size based on a 50 time-step window.
    dynamic_window_size = 50 * overall_avg

    print("\n=== Report Counts Per Relay ===")
    for relay_id, avg in per_relay_avg.items():
        print(f"Relay {relay_id}: {avg:.2f} reports per time step")
    print(f"\nOverall average reports per time step: {overall_avg:.2f}")
    print(f"Standard deviation: {overall_std:.2f}")
    print(f"Suggested dynamic window size (50 time steps * avg reports): {dynamic_window_size:.2f}\n")

    # Prepare simulation results data to be saved.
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

    # Save simulation results to a CSV file.
    track_and_save_simulation_results(simulation_data)

    # Create individual plots for each relay
    # Uncomment the following code to plot individual relay bandwidths over
    """for relay_id in relay_dict.keys():
        plt.figure(figsize=(10, 5))
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Relay {relay_id} (Mbps)',
            linewidth=2
        )
        plt.xlabel('Time Steps')
        plt.ylabel('Perceived Bandwidth (Mbps)')
        plt.title(f'Perceived Bandwidth Over Time - Relay {relay_id}')
        plt.legend()
        plt.grid(True)
        plt.show()"""

    # Plot the perceived bandwidth over time.
    plt.figure(figsize=(14, 8))

    # Plot targeted guard relays with bold, solid lines.
    guard_colors = ['red', 'magenta', 'brown', 'darkred']  # Colors for targeted guard relays.
    for i, relay_id in enumerate(target_guard_relays):
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Target Guard Relay {relay_id} (Mbps)',
            linewidth=2,
            color=guard_colors[i % len(guard_colors)]
        )

    # Plot targeted exit relays with bold, solid lines.
    exit_colors = ['orange', 'gold', 'coral', 'darkorange']  # Colors for targeted exit relays.
    for i, relay_id in enumerate(target_exit_relays):
        plt.plot(
            range(time_steps),
            [bandwidth_over_time[relay_id][t] for t in range(time_steps)],
            label=f'Target Exit Relay {relay_id} (Mbps)',
            linewidth=2,
            color=exit_colors[i % len(exit_colors)]
        )

    # Plot a few non-targeted relays using a dashed gray line for contrast.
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

    # Plot the percentage of circuits with both targeted relays over time.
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

# Relay configuration: set the minimum and maximum actual bandwidths (in Mbps).
RELAY_BW_MIN = 80    # Minimum actual bandwidth.
RELAY_BW_MAX = 100   # Maximum actual bandwidth.

# Network topology: number of relays in each category.
NUM_GUARD_RELAYS = 16
NUM_MIDDLE_RELAYS = 16
NUM_EXIT_RELAYS = 16

# Client configuration: total number of clients and the fraction that are malicious.
NUM_CLIENTS = 200
MALICIOUS_CLIENT_FRACTION = 0.05  # Fraction of clients that behave maliciously. (.25 = 25%)
OVER_REPORT = 2  # Factor for over-reporting bandwidth (used in malicious reports).

# Simulation runtime and malicious behavior type.
TIME_STEPS = 200
MALICIOUS_BEHAVIOR = 'over_report'  # Options: 'over_report', 'bad_mouth', or 'random'.

# Target relay configuration: number of targeted guard and exit relays.
NUM_TARGET_GUARD_RELAYS = 2
NUM_TARGET_EXIT_RELAYS = 2

# Maximum number of historical reports to consider when calculating the median.
MAX_REPORT_HISTORY = 50

# Set a random seed for reproducibility.
#random.seed(1)

# Run the network simulation with the configured parameters.
simulate_network(
    num_guard_relays=NUM_GUARD_RELAYS,
    num_middle_relays=NUM_MIDDLE_RELAYS,
    num_exit_relays=NUM_EXIT_RELAYS,
    num_clients=NUM_CLIENTS,
    malicious_client_fraction=MALICIOUS_CLIENT_FRACTION,
    time_steps=TIME_STEPS,
    malicious_behavior=MALICIOUS_BEHAVIOR
)

import random
import matplotlib.pyplot as plt
from statistics import median

# Global relay dictionary for easy lookup
relay_dict = {}

class Relay:
    def __init__(self, relay_id, actual_bandwidth, role, is_malicious=False):
        self.id = relay_id
        self.actual_bandwidth = actual_bandwidth
        self.role = role  # 'entry', 'middle', 'exit'
        self.is_malicious = is_malicious
        # Initially, perceived bandwidth is the same as actual
        self.reported_bandwidth = actual_bandwidth

class Client:
    def __init__(self, client_id, target_relays, is_malicious=False):
        self.id = client_id
        self.is_malicious = is_malicious
        self.target_relays = target_relays

    def select_circuit(self, authority, relay_dict):
        circuit = []
        for role in ['entry', 'middle', 'exit']:
            total_bandwidth = sum(authority.perceived_bandwidths[role].values())
            relay_probabilities = {
                relay_id: bw / total_bandwidth for relay_id, bw in authority.perceived_bandwidths[role].items()
            }
            relay_id = random.choices(
                population=list(relay_probabilities.keys()),
                weights=list(relay_probabilities.values()),
                k=1
            )[0]
            relay = relay_dict[relay_id]
            circuit.append(relay)
        return circuit

    def measure_bandwidth(self, circuit):
        actual_bandwidths = [relay.actual_bandwidth for relay in circuit]
        return median(actual_bandwidths)

    def report_bandwidth(self, circuit, measured_bandwidth):
        reports = []
        for relay in circuit:
            if self.is_malicious and relay.id in self.target_relays:
                reported_bw = measured_bandwidth + 20
            else:
                reported_bw = measured_bandwidth
            reports.append({'relay_id': relay.id, 'reported_bandwidth': reported_bw})
        return reports

class BandwidthAuthority:
    def __init__(self, relays):
        self.perceived_bandwidths = {
            role: {relay.id: relay.reported_bandwidth for relay in relays if relay.role == role}
            for role in ['entry', 'middle', 'exit']
        }

    def update_bandwidths(self, client_reports):
        relay_reports = {}
        for report in client_reports:
            relay_id = report['relay_id']
            reported_bw = report['reported_bandwidth']
            if relay_id not in relay_reports:
                relay_reports[relay_id] = []
            relay_reports[relay_id].append(reported_bw)

        for relay_id, reports in relay_reports.items():
            average_reported_bw = sum(reports) / len(reports)
            relay = relay_dict[relay_id]
            role = relay.role
            self.perceived_bandwidths[role][relay_id] = average_reported_bw

def simulate_network(num_guard_relays, num_middle_relays, num_exit_relays, num_clients, malicious_client_fraction, time_steps):
    relays = []
    relay_id = 0
    roles = [('entry', num_guard_relays), ('middle', num_middle_relays), ('exit', num_exit_relays)]
    global relay_dict
    relay_dict = {}

    # Set up relays, picking one or two specific relays as the targets for malicious manipulation
    target_relays = set()
    for role, num_relays in roles:
        for _ in range(num_relays):
            is_malicious = False
            actual_bw = random.uniform(80, 100)
            relay = Relay(relay_id=relay_id, actual_bandwidth=actual_bw, role=role, is_malicious=is_malicious)
            relays.append(relay)
            relay_dict[relay_id] = relay
            relay_id += 1

    # Randomly choose 1-2 relays to be targets for bandwidth manipulation
    target_relays = random.sample(list(relay_dict.keys()), 2)

    # Initialize clients, marking a fraction as malicious
    clients = []
    num_malicious_clients = int(num_clients * malicious_client_fraction)
    for i in range(num_clients):
        is_malicious = i < num_malicious_clients
        client = Client(client_id=i, target_relays=target_relays, is_malicious=is_malicious)
        clients.append(client)

    authority = BandwidthAuthority(relays)
    bandwidth_over_time = {relay.id: [] for relay in relays}

    for t in range(time_steps):
        client_reports = []
        for client in clients:
            circuit = client.select_circuit(authority, relay_dict)
            measured_bandwidth = client.measure_bandwidth(circuit)
            reports = client.report_bandwidth(circuit, measured_bandwidth)
            client_reports.extend(reports)

        authority.update_bandwidths(client_reports)

        # Record perceived bandwidths for each relay at this timestep
        for relay in relays:
            bandwidth_over_time[relay.id].append(authority.perceived_bandwidths[relay.role][relay.id])

    # Plotting perceived bandwidth changes over time for target and some non-target relays
    plt.figure(figsize=(12, 6))
    for relay_id, bandwidths in bandwidth_over_time.items():
        if relay_id in target_relays or random.random() < 0.2:  # Plot target relays and a few others for context
            plt.plot(range(time_steps), bandwidths, label=f'Relay {relay_id}')
    plt.xlabel('Time Steps')
    plt.ylabel('Perceived Bandwidth')
    plt.title('Relay Perceived Bandwidth Fluctuations Over Time (Targeted Manipulation)')
    plt.legend()
    plt.show()

# Run the simulation with the updated logic
simulate_network(
    num_guard_relays=5,
    num_middle_relays=5,
    num_exit_relays=5,
    num_clients=100,
    malicious_client_fraction=0.1,
    time_steps=200
)

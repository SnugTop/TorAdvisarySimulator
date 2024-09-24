import random
import matplotlib.pyplot as plt

# Global relay dictionary for easy lookup
relay_dict = {}

class Relay:
    def __init__(self, relay_id, actual_bandwidth, role, is_malicious=False):
        self.id = relay_id
        self.actual_bandwidth = actual_bandwidth
        self.role = role  # 'entry', 'middle', 'exit'
        self.is_malicious = is_malicious
        # Malicious relays over-report their bandwidth
        self.reported_bandwidth = actual_bandwidth * 2 if is_malicious else actual_bandwidth

class Client:
    def __init__(self, client_id):
        self.id = client_id

    def measure_bandwidth(self, circuit):
        # The bandwidth is constrained by the slowest relay in the circuit
        actual_bandwidths = [relay.actual_bandwidth for relay in circuit]
        # Simulate measuring the actual bandwidth (could add noise if desired)
        return min(actual_bandwidths)

    def report_bandwidth(self, circuit):
        measured_bandwidth = self.measure_bandwidth(circuit)
        # Report measured bandwidths for each relay in the circuit
        return [{'relay_id': relay.id, 'measured_bandwidth': measured_bandwidth} for relay in circuit]

class BandwidthAuthority:
    def __init__(self, relays):
        # Start with relays' reported bandwidths, categorized by role
        self.perceived_bandwidths = {
            role: {relay.id: relay.reported_bandwidth for relay in relays if relay.role == role}
            for role in ['entry', 'middle', 'exit']
        }

    def assign_clients(self, clients):
        assignments = {}
        for client in clients:
            circuit = []
            for role in ['entry', 'middle', 'exit']:
                total_bandwidth = sum(self.perceived_bandwidths[role].values())
                relay_probabilities = {
                    relay_id: bw / total_bandwidth for relay_id, bw in self.perceived_bandwidths[role].items()
                }
                relay_id = random.choices(
                    population=list(relay_probabilities.keys()),
                    weights=list(relay_probabilities.values()),
                    k=1
                )[0]
                relay = relay_dict[relay_id]
                circuit.append(relay)
            assignments[client.id] = circuit
        return assignments

    def update_bandwidths(self, client_reports):
        # Aggregate reports for each relay
        for report_set in client_reports:
            for report in report_set:
                relay_id = report['relay_id']
                measured_bw = report['measured_bandwidth']
                # Find the role of the relay
                for role in ['entry', 'middle', 'exit']:
                    if relay_id in self.perceived_bandwidths[role]:
                        # Update perceived bandwidth (simple averaging)
                        self.perceived_bandwidths[role][relay_id] = (
                            self.perceived_bandwidths[role][relay_id] + measured_bw
                        ) / 2
                        break

def simulate_network(num_relays_per_role, num_malicious_relays, num_clients, time_steps):
    # Initialize relays
    relays = []
    roles = ['entry', 'middle', 'exit']
    relay_id = 0
    malicious_relays_assigned = 0

    for role in roles:
        for _ in range(num_relays_per_role):
            is_malicious = False
            if malicious_relays_assigned < num_malicious_relays:
                is_malicious = True
                malicious_relays_assigned += 1

            if not is_malicious:
                actual_bw = random.uniform(80, 100)  # Higher bandwidth for truthful relays
            else:
                actual_bw = random.uniform(10, 30)   # Lower bandwidth for malicious relays

            relay = Relay(relay_id=relay_id, actual_bandwidth=actual_bw, role=role, is_malicious=is_malicious)
            relays.append(relay)
            relay_dict[relay_id] = relay  # Add to global relay_dict for easy access
            relay_id += 1

    # Initialize clients
    clients = [Client(client_id=i) for i in range(num_clients)]

    # Initialize bandwidth authority
    authority = BandwidthAuthority(relays)

    # Data for plotting
    relay_bandwidth_over_time = {relay.id: [] for relay in relays}

    for t in range(time_steps):
        # Assign clients to circuits
        assignments = authority.assign_clients(clients)

        # Clients measure and report bandwidths
        client_reports = []
        for client in clients:
            circuit = assignments[client.id]
            report = client.report_bandwidth(circuit)
            client_reports.append(report)

        # Authority updates perceived bandwidths
        authority.update_bandwidths(client_reports)

        # Record bandwidths
        for role in ['entry', 'middle', 'exit']:
            for relay_id in authority.perceived_bandwidths[role]:
                relay_bandwidth_over_time[relay_id].append(authority.perceived_bandwidths[role][relay_id])

    # Plot the results
    plt.figure(figsize=(12, 6))
    for relay in relays:
        times = range(time_steps)
        bandwidths = relay_bandwidth_over_time[relay.id]
        label = f"Relay {relay.id} ({relay.role}, {'Malicious' if relay.is_malicious else 'Truthful'})"
        plt.plot(times, bandwidths, label=label)

    plt.xlabel('Time Steps')
    plt.ylabel('Perceived Bandwidth')
    plt.title('Relay Bandwidth Over Time')
    plt.legend()
    plt.show()

# Run the simulation
simulate_network(
    num_relays_per_role=100,    # Number of relays per role (entry, middle, exit)
    num_malicious_relays=12,   # Total number of malicious relays across all roles
    num_clients=1000,          # Number of clients
    time_steps=20             # Number of time steps to simulate
)

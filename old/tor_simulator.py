import random
import matplotlib.pyplot as plt
from statistics import median

# Global relay dictionary for easy lookup
relay_dict = {}

class Relay:
    """
    Represents a relay in the network with specific characteristics.
    
    Attributes:
        id (int): Unique identifier for the relay.
        actual_bandwidth (float): Actual, fixed bandwidth of the relay.
        role (str): The relay's role in the network ('guard', 'middle', or 'exit').
        is_malicious (bool): Indicates if the relay is malicious.
        reported_bandwidth (float): The bandwidth initially perceived by the authority, 
                                    which can be influenced by client reports.
    """
    def __init__(self, relay_id, actual_bandwidth, role, is_malicious=False):
        self.id = relay_id
        self.actual_bandwidth = actual_bandwidth
        self.role = role  # 'guard', 'middle', 'exit'
        self.is_malicious = is_malicious
        self.reported_bandwidth = actual_bandwidth


class Client:
    """
    Represents a client that forms circuits, measures bandwidth, and reports it to the authority.
    
    Attributes:
        id (int): Unique identifier for the client.
        is_malicious (bool): Indicates if the client is malicious.
        target_relays (list[int]): List of relay IDs the client targets for manipulation.
    """
    def __init__(self, client_id, target_relays, is_malicious=False):
        self.id = client_id
        self.is_malicious = is_malicious
        self.target_relays = target_relays

    def select_circuit(self, authority, relay_dict):
        """
        Selects a circuit of three relays (guard, middle, exit) based on perceived bandwidth.
        
        Parameters:
            authority (BandwidthAuthority): The authority managing perceived relay bandwidths.
            relay_dict (dict): Dictionary containing all relay instances by their ID.
            
        Returns:
            list[Relay]: Selected relays for the circuit.
        """
        circuit = []
        for role in ['guard', 'middle', 'exit']:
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
        """
        Measures the median bandwidth of a circuit based on the relays’ actual bandwidths.
        
        Parameters:
            circuit (list[Relay]): Selected circuit relays.
            
        Returns:
            float: The median bandwidth of the circuit.
        """
        actual_bandwidths = [relay.actual_bandwidth for relay in circuit]
        return median(actual_bandwidths)

    def report_bandwidth(self, circuit, measured_bandwidth):
        """
        Generates a bandwidth report for each relay in the circuit.
        
        Parameters:
            circuit (list[Relay]): Selected circuit relays.
            measured_bandwidth (float): Measured median bandwidth for the circuit.
            
        Returns:
            list[dict]: List of reports with each relay’s ID and reported bandwidth.
        """
        reports = []
        for relay in circuit:
            reported_bw = measured_bandwidth
            if self.is_malicious and relay.id in self.target_relays:
                reported_bw += 20  # Malicious clients over-report for targeted relays
            reports.append({'relay_id': relay.id, 'reported_bandwidth': reported_bw})
        return reports


class BandwidthAuthority:
    """
    Manages relay perceived bandwidths based on recent client reports.
    
    Attributes:
        relay_reports (dict): Stores recent reports for each relay.
        perceived_bandwidths (dict): Current perceived bandwidths by role for each relay.
    """
    def __init__(self, relays):
        self.relay_reports = {relay.id: [] for relay in relays}
        self.perceived_bandwidths = {
            role: {relay.id: relay.reported_bandwidth for relay in relays if relay.role == role}
            for role in ['guard', 'middle', 'exit']
        }

    def update_bandwidths(self, client_reports):
        """
        Updates the perceived bandwidth of each relay based on recent client reports.
        
        Parameters:
            client_reports (list[dict]): List of client reports with relay IDs and reported bandwidths.
        """
        for report in client_reports:
            relay_id = report['relay_id']
            reported_bw = report['reported_bandwidth']
            self.relay_reports[relay_id].append(reported_bw)
            if len(self.relay_reports[relay_id]) > 10:
                self.relay_reports[relay_id].pop(0)

        for relay_id, reports in self.relay_reports.items():
            if reports:
                median_bw = median(reports)
                relay = relay_dict[relay_id]
                role = relay.role
                self.perceived_bandwidths[role][relay_id] = median_bw


def simulate_network(num_guard_relays, num_middle_relays, num_exit_relays, num_clients, malicious_client_fraction, time_steps):
    """
    Simulates a network of relays and clients reporting bandwidths, showing how manipulation affects perceived bandwidth.
    
    Parameters:
        num_guard_relays (int): Number of guard relays.
        num_middle_relays (int): Number of middle relays.
        num_exit_relays (int): Number of exit relays.
        num_clients (int): Number of clients in the network.
        malicious_client_fraction (float): Fraction of clients that are malicious.
        time_steps (int): Number of time steps to run the simulation.
    """
    relays = []
    relay_id = 0
    roles = [('guard', num_guard_relays), ('middle', num_middle_relays), ('exit', num_exit_relays)]
    global relay_dict
    relay_dict = {}

    for role, num_relays in roles:
        for _ in range(num_relays):
            is_malicious = False
            actual_bw = random.uniform(80, 100)
            relay = Relay(relay_id=relay_id, actual_bandwidth=actual_bw, role=role, is_malicious=is_malicious)
            relays.append(relay)
            relay_dict[relay_id] = relay
            relay_id += 1

    # Randomly choose 1-2 relays to be targets for bandwidth manipulation
    target_relays = random.sample(list(relay_dict.keys()), 1)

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
    plt.figure(figsize=(24, 20))

# Plot the targeted relay with a distinct color and style
    for relay_id, bandwidths in bandwidth_over_time.items():
        if relay_id in target_relays:
        # Plot targeted relays in red with a thicker line and explicit label
         plt.plot(range(time_steps), bandwidths, label=f'Targeted Relay {relay_id}', linewidth=3, color="red")
        elif random.random() < 0.1:  # Plot a subset of non-targeted relays for context
            plt.plot(range(time_steps), bandwidths, label=f'Relay {relay_id}', linewidth=1, color="blue")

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

import csv
import os
import matplotlib.pyplot as plt

def plot_simulation_results(csv_file="simulation_results.csv"):
    """
    Reads simulation data from a CSV file and plots the percentage of malicious clients
    against the percentage of flows through both malicious relays.

    Parameters:
    - csv_file (str): The path to the CSV file containing simulation results.
    """
    if not os.path.isfile(csv_file):
        print(f"File '{csv_file}' not found. Generating example data.")
        # Example data if file doesn't exist
        example_data = [
            {"num_clients": 100, "num_guard_relays": 5, "num_middle_relays": 5, "num_exit_relays": 5,
             "malicious_client_fraction": 0.1, "time_steps": 200, "malicious_behavior": "random",
             "percent_circuits_with_both_malicious_relays": 15.0},
            {"num_clients": 100, "num_guard_relays": 5, "num_middle_relays": 5, "num_exit_relays": 5,
             "malicious_client_fraction": 0.2, "time_steps": 200, "malicious_behavior": "random",
             "percent_circuits_with_both_malicious_relays": 30.0},
            {"num_clients": 100, "num_guard_relays": 5, "num_middle_relays": 5, "num_exit_relays": 5,
             "malicious_client_fraction": 0.3, "time_steps": 200, "malicious_behavior": "random",
             "percent_circuits_with_both_malicious_relays": 45.0},
        ]
        # Save example data to the file for demonstration
        fieldnames = example_data[0].keys()
        with open(csv_file, mode="w", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(example_data)

    # Read data from CSV
    malicious_fractions = []
    flows_through_both = []
    with open(csv_file, mode="r") as file:
        reader = csv.DictReader(file)
        for row in reader:
            malicious_fractions.append(float(row["malicious_client_fraction"]) * 100)  # Convert to percentage
            flows_through_both.append(float(row["percent_circuits_with_both_malicious_relays"]))

    # Plot the results
    plt.figure(figsize=(10, 6))
    plt.plot(malicious_fractions, flows_through_both, marker='o', linestyle='-', color='blue', label='Simulation Data')
    plt.xlabel("Percentage of Malicious Clients (%)")
    plt.ylabel("Percentage of Flows Through Both Malicious Relays (%)")
    plt.title("Impact of Malicious Clients on Relay Usage")
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.show()

# Run the function
plot_simulation_results()

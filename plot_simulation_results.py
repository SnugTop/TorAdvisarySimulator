import pandas as pd
import matplotlib.pyplot as plt

# Read the simulation results from the CSV file
df = pd.read_csv("simulation_results.csv")

# If no data was recorded, exit early.
if df.empty:
    print("No simulation results found in simulation_results.csv")
    exit()

# Group the results by the malicious_client_fraction field.
grouped = df.groupby("malicious_client_fraction")

plt.figure(figsize=(14, 8))

# For each unique malicious client fraction, plot a line for the percent circuits value.
# Here we assume that for each fraction there may be several simulation runs,
# and we plot them (using the run order as the x-axis) so that each line is a separate group.
for frac, group in grouped:
    # Reset the index so that we have a simple simulation-run index.
    group = group.reset_index(drop=True)
    x = group.index  # x-axis: simulation run index for this malicious fraction group
    y = group["percent_circuits_with_both_malicious_relays"]
    plt.plot(x, y, marker='o', label=f'Malicious Fraction: {frac}')

plt.xlabel("Simulation Run Index (for a given malicious fraction)")
plt.ylabel("Percent Circuits with Both Targeted Relays (%)")
plt.title("Percent Circuits with Both Targeted Relays by Malicious Client Fraction")
plt.legend(title="Malicious Client Fraction")
plt.grid(True)
plt.tight_layout()
plt.show()

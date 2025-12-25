import subprocess
import re
import csv
import matplotlib.pyplot as plt
import numpy as np

# Configuration
WAF_URL = "http://localhost:8080"  # Replace with your WAF endpoint
TEST_DURATION = 30  # Duration of the stress test in seconds
CONCURRENT_CONNECTIONS = 100000  # Number of concurrent connections
OUTPUT_FILE = "stress_test_results.log"  # File to save the results

# Function to run the stress test
def run_stress_test():
    print("Running stress test...")
    try:
        # Use wrk for stress testing
        result = subprocess.run(
            [
                "wrk",
                "-t4",  # Number of threads
                f"-c{CONCURRENT_CONNECTIONS}",  # Concurrent connections
                f"-d{TEST_DURATION}s",  # Duration
                WAF_URL,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return result.stdout
    except FileNotFoundError:
        print("Error: wrk is not installed. Please install wrk and try again.")
        exit(1)

# Function to parse wrk output
def parse_results(wrk_output):
    print("Parsing stress test results...")
    # Extract metrics using regular expressions
    requests_per_second = re.search(r"Requests/sec:\s+([\d.]+)", wrk_output)
    latency = re.search(r"Latency\s+([\d.]+)ms", wrk_output)
    errors = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", wrk_output)

    # Default values if metrics are not found
    rps = float(requests_per_second.group(1)) if requests_per_second else 0
    avg_latency = float(latency.group(1)) if latency else 0
    error_count = int(errors.group(1)) if errors else 0

    return rps, avg_latency, error_count

# Function to save results to a log file
def save_results(rps, avg_latency, error_count):
    print(f"Saving results to {OUTPUT_FILE}...")
    with open(OUTPUT_FILE, "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["time", "requests_per_second", "avg_latency_ms", "error_count"])
        for t in range(TEST_DURATION):
            writer.writerow([t, rps, avg_latency, error_count])

# Function to generate diagrams
def generate_diagrams():
    print("Generating diagrams...")
    # Load the log file
    data = np.genfromtxt(OUTPUT_FILE, delimiter=",", names=True, skip_header=0)

    # Extract data
    time_intervals = data["time"]
    rps = data["requests_per_second"]
    latency = data["avg_latency_ms"]
    errors = data["error_count"]

    # Plot Request Throughput
    plt.figure(figsize=(8, 5))
    plt.plot(time_intervals, rps, label="Requests per Second", color="blue")
    plt.title("Request Throughput Over Time")
    plt.xlabel("Time (seconds)")
    plt.ylabel("Requests per Second")
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.savefig("request_throughput.png")
    plt.show()

    # Plot Response Time
    plt.figure(figsize=(8, 5))
    plt.plot(time_intervals, latency, label="Average Latency (ms)", color="green")
    plt.title("Response Time Over Time")
    plt.xlabel("Time (seconds)")
    plt.ylabel("Latency (ms)")
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.savefig("response_time.png")
    plt.show()

    # Plot Error Rate
    plt.figure(figsize=(8, 5))
    plt.plot(time_intervals, errors, label="Error Count", color="red")
    plt.title("Error Count Over Time")
    plt.xlabel("Time (seconds)")
    plt.ylabel("Error Count")
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.savefig("error_count.png")
    plt.show()

# Main function
if __name__ == "__main__":
    # Run the stress test
    wrk_output = run_stress_test()

    # Parse the results
    rps, avg_latency, error_count = parse_results(wrk_output)

    # Save the results
    save_results(rps, avg_latency, error_count)

    # Generate diagrams
    generate_diagrams()

    print("Stress test completed successfully!")
    print(f"Results saved to {OUTPUT_FILE}")
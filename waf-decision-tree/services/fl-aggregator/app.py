import os, threading, time
from flask import Flask, jsonify
import flwr as fl

FL_ADDRESS = os.environ.get("FL_ADDRESS", "0.0.0.0:8085")
FL_ROUNDS  = int(os.environ.get("FL_ROUNDS", "50"))
MIN_CLIENTS= int(os.environ.get("FL_MIN_CLIENTS", "1"))
LOCAL_STEPS= int(os.environ.get("FL_LOCAL_STEPS", "10"))

app = Flask(__name__)

@app.route("/health")
def health():
    return jsonify({"status":"healthy","service":"fl-aggregator",
                    "address":FL_ADDRESS,"rounds":FL_ROUNDS,
                    "min_clients":MIN_CLIENTS,"local_steps":LOCAL_STEPS})

def on_fit_config(rnd: int):
    # tell clients how much local training to do per round
    return {"local_steps": LOCAL_STEPS}

def run_flower():
    strategy = fl.server.strategy.FedAvg(
        fraction_fit=1.0,
        fraction_evaluate=0.0,
        min_fit_clients=MIN_CLIENTS,
        min_available_clients=MIN_CLIENTS,
        on_fit_config_fn=on_fit_config,
    )
    fl.server.start_server(
        server_address=FL_ADDRESS,
        strategy=strategy,
        config=fl.server.ServerConfig(num_rounds=FL_ROUNDS),
    )

if __name__ == "__main__":
    t = threading.Thread(target=run_flower, daemon=True)
    t.start()
    # give Flower a moment to bind
    time.sleep(1.0)
    app.run(host="0.0.0.0", port=8086, debug=False)

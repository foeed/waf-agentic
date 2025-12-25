#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import time
import threading
import random
import pickle
import math
import glob
import csv
from datetime import datetime
from collections import deque

import numpy as np
try:
    import tensorflow as tf  # will be lazily re-imported where needed if this fails
except Exception:
    tf = None

import redis
import logging
from flask import Flask, request, jsonify
from flask_cors import CORS

# ------------------------------------------------------------------------------
# Service / Env
# ------------------------------------------------------------------------------
SERVICE_NAME = "rl_agent"

# Optional: federated learning (Flower)
FL_ENABLE = os.environ.get("FL_ENABLE", "true").lower() == "true"
FL_SERVER = os.environ.get("FL_SERVER", "fl-aggregator:8085")
FL_DP_SIGMA = float(os.environ.get("FL_DP_SIGMA", "0.0"))  # Gaussian noise on weights (optional DP)

# Supervised model & data locations
MODEL_DIR = os.environ.get("MODEL_DIR", "/app/models")
TRAIN_DATA_GLOB = os.environ.get("TRAIN_DATA_GLOB", "/app/data/training/*/dataset.csv")

# RL replay weighting (used by RLAgent during replay training)
CLASS_WEIGHT_ALLOW = float(os.environ.get("CLASS_WEIGHT_ALLOW", "1.0"))
CLASS_WEIGHT_BLOCK = float(os.environ.get("CLASS_WEIGHT_BLOCK", "2.5"))
CLASS_WEIGHT_CHALLENGE = float(os.environ.get("CLASS_WEIGHT_CHALLENGE", "0.8"))

# ------------------------------------------------------------------------------
# Flask + Metrics
# ------------------------------------------------------------------------------
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

redis_client = redis.Redis(host="redis", port=6379, decode_responses=False)

REQS = Counter("http_requests_total", "Total HTTP requests", ["service", "endpoint", "method", "code"])
LAT = Histogram("http_request_duration_seconds", "Request latency in seconds", ["service", "endpoint", "method"])

DECISIONS = Counter("rl_decisions_total", "Decisions emitted", ["decision"])
FEEDBACKS = Counter("rl_feedback_total", "Feedback processed", ["type"])
REWARD_HIST = Histogram("rl_feedback_reward", "Reward distribution", buckets=[-20, -10, -5, -1, 0, 1, 5, 10, 15])
MEMORY_SIZE = Gauge("rl_replay_memory_size", "Replay buffer size")

@app.before_request
def _t0():
    request._t0 = time.time()

@app.after_request
def _t1(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time() - getattr(request, "_t0", time.time())))
    except Exception:
        pass
    return resp

@app.route("/metrics")
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

# ------------------------------------------------------------------------------
# Simple health
# ------------------------------------------------------------------------------
@app.route("/health")
def health():
    return jsonify({"status": "healthy", "service": SERVICE_NAME, "fl_enabled": FL_ENABLE, "fl_server": FL_SERVER})

# ------------------------------------------------------------------------------
# RL Agent (DQN-style) for /decide and /feedback
# ------------------------------------------------------------------------------
class RLAgent:
    def __init__(self, state_size=10, action_size=4):
        # 0:ALLOW, 1:MONITOR, 2:CHALLENGE, 3:BLOCK
        self.state_size = state_size
        self.action_size = action_size
        self.memory = deque(maxlen=2000)

        self.epsilon = 0.1
        self.epsilon_min = 0.01
        self.epsilon_decay = 0.995
        self.learning_rate = 0.001
        self.gamma = 0.95

        self.model = self._build_model()
        self.target_model = self._build_model()
        self.update_target_model()

    def _lazy_tf(self):
        global tf
        if tf is None:
            import importlib
            tf = importlib.import_module("tensorflow")
        return tf

    def _build_model(self):
        tfl = self._lazy_tf().keras
        m = tfl.Sequential([
            tfl.layers.Input(shape=(self.state_size,)),
            tfl.layers.Dense(128, activation="relu"),
            tfl.layers.Dropout(0.2),
            tfl.layers.Dense(64, activation="relu"),
            tfl.layers.Dropout(0.2),
            tfl.layers.Dense(32, activation="relu"),
            tfl.layers.Dense(self.action_size, activation="linear"),
        ])
        m.compile(loss="mse", optimizer=tfl.optimizers.Adam(learning_rate=self.learning_rate))
        return m

    def update_target_model(self):
        self.target_model.set_weights(self.model.get_weights())

    @staticmethod
    def _to_2d(x):
        a = np.asarray(x, dtype=float)
        return a if a.ndim == 2 else np.expand_dims(a, 0)

    def remember(self, s, a, r, ns, done):
        self.memory.append((
            np.asarray(s, dtype=float).reshape(-1),
            int(a),
            float(r),
            np.asarray(ns, dtype=float).reshape(-1),
            bool(done),
        ))
        MEMORY_SIZE.set(len(self.memory))

    def act(self, state):
        s = np.asarray(state, dtype=float).reshape(1, -1)
        if np.random.random() <= self.epsilon:
            return random.randrange(self.action_size)
        q = self.model.predict(s, verbose=0)[0]
        return int(np.argmax(q))

    def replay(self, batch_size=32):
        if len(self.memory) < batch_size:
            return
        batch = random.sample(self.memory, batch_size)
        states = np.stack([b[0] for b in batch], axis=0)
        actions = np.array([b[1] for b in batch])
        rewards = np.array([b[2] for b in batch], dtype=float)
        next_states = np.stack([b[3] for b in batch], axis=0)
        dones = np.array([b[4] for b in batch], dtype=bool)

        targets = self.model.predict(states, verbose=0)
        next_q = self.target_model.predict(next_states, verbose=0)

        for i in range(batch_size):
            targets[i, actions[i]] = rewards[i] if dones[i] else rewards[i] + self.gamma * float(np.max(next_q[i]))

        # class weights on actions: map ALLOW->0, BLOCK->3, CHALLENGE->2; MONITOR(1) inherits 1.0
        cw = {0: CLASS_WEIGHT_ALLOW, 3: CLASS_WEIGHT_BLOCK, 2: CLASS_WEIGHT_CHALLENGE}
        self.model.fit(states, targets, epochs=1, verbose=0, class_weight=cw)

        if self.epsilon > self.epsilon_min:
            self.epsilon *= self.epsilon_decay

    def get_state_vector(self, request_data: dict):
        s = np.zeros(self.state_size, dtype=float)
        s[0] = float(request_data.get("threat_score", 0.0) or 0.0)
        s[1] = len(request_data.get("path", "") or "") / 100.0
        content = (request_data.get("content") or "").lower()
        s[2] = 1.0 if "sql" in content else 0.0
        s[3] = 1.0 if "script" in content else 0.0
        s[4] = (request_data.get("request_rate", 0.0) or 0.0) / 100.0
        s[5] = 1.0 if request_data.get("is_authenticated", False) else 0.0
        s[6] = float(request_data.get("ip_reputation", 0.0) or 0.0)
        s[7] = 1.0 if request_data.get("has_captcha_token", False) else 0.0
        s[8] = (request_data.get("previous_violations", 0) or 0) / 10.0
        s[9] = (request_data.get("session_age", 0.0) or 0.0) / 3600.0
        return s

    def calculate_reward(self, action: int, feedback: dict):
        if feedback.get("false_positive"):
            FEEDBACKS.labels("false_positive").inc()
            return -10
        if feedback.get("true_positive"):
            FEEDBACKS.labels("true_positive").inc()
            return 10
        if feedback.get("false_negative"):
            FEEDBACKS.labels("false_negative").inc()
            return -15
        # neutral shaping
        return {0: 1, 1: 0.5, 2: -0.5}.get(int(action), -1)


rl_agent = RLAgent()

# Load saved RL models if present
try:
    rl_agent.model = tf.keras.models.load_model(os.path.join(MODEL_DIR, "rl_model.h5")) if tf else rl_agent.model
    rl_agent.target_model = tf.keras.models.load_model(os.path.join(MODEL_DIR, "rl_target_model.h5")) if tf else rl_agent.target_model
    logger.info("Loaded saved RL models")
except Exception:
    logger.info("Starting with new RL models")

@app.route("/decide", methods=["POST"])
def decide():
    data = request.get_json(force=True, silent=True) or {}
    s = rl_agent.get_state_vector(data)
    action = rl_agent.act(s)
    decision = ["ALLOW", "MONITOR", "CHALLENGE", "BLOCK"][action]
    DECISIONS.labels(decision).inc()

    decision_id = data.get("request_id", str(datetime.utcnow().timestamp()))
    payload = {
        "state": s,
        "action": int(action),
        "decision": decision,
        "timestamp": datetime.utcnow().isoformat(),
    }
    redis_client.setex(f"decision:{decision_id}", 3600, pickle.dumps(payload))

    conf = float(np.max(rl_agent.model.predict(rl_agent._to_2d(s), verbose=0)[0]))
    return jsonify({"success": True, "decision": decision, "action": int(action), "confidence": conf, "decision_id": decision_id})

@app.route("/feedback", methods=["POST"])
def feedback():
    data = request.get_json(force=True, silent=True) or {}
    decision_id = data.get("decision_id")
    fb = data.get("feedback") or {}
    stored = redis_client.get(f"decision:{decision_id}")
    if not stored:
        return jsonify({"success": False, "error": "Decision not found"}), 404

    d = pickle.loads(stored)
    reward = rl_agent.calculate_reward(d["action"], fb)
    REWARD_HIST.observe(reward)

    prev = np.asarray(d["state"], dtype=float)
    nxt = prev.copy()
    done = bool(fb.get("session_ended", False))

    rl_agent.remember(prev, d["action"], reward, nxt, done)
    if len(rl_agent.memory) > 32:
        rl_agent.replay()
    if redis_client.incr("update_counter") % 100 == 0:
        rl_agent.update_target_model()
        logger.info("Updated target model")

    return jsonify({"success": True, "reward": reward, "epsilon": rl_agent.epsilon})

@app.route("/save_model", methods=["POST"])
def save_model():
    os.makedirs(MODEL_DIR, exist_ok=True)
    rl_agent.model.save(os.path.join(MODEL_DIR, "rl_model.h5"))
    rl_agent.target_model.save(os.path.join(MODEL_DIR, "rl_target_model.h5"))
    return jsonify({"success": True})

# ------------------------------------------------------------------------------
# Federated client (Flower) runs in background if enabled
# ------------------------------------------------------------------------------
if FL_ENABLE:
    import flwr as _flwr

    def _dp(weights):
        if FL_DP_SIGMA <= 0:
            return weights
        noisy = []
        for w in weights:
            noisy.append(w + np.random.normal(0.0, FL_DP_SIGMA, size=w.shape))
        return noisy

    def start_fl_client():
        class Client(_flwr.client.NumPyClient):
            def get_parameters(self, config):
                return rl_agent.model.get_weights()

            def fit(self, parameters, config):
                rl_agent.model.set_weights(parameters)
                steps = int(config.get("local_steps", 10))
                for _ in range(steps):
                    rl_agent.replay(batch_size=32)
                rl_agent.update_target_model()
                w = _dp(rl_agent.model.get_weights())
                return w, len(rl_agent.memory), {"steps": steps}

            def evaluate(self, parameters, config):
                rl_agent.model.set_weights(parameters)
                # In RL, evaluation is problem-specific; return proxy 0.0 loss
                return 0.0, len(rl_agent.memory), {}

        def run():
            while True:
                try:
                    _flwr.client.start_numpy_client(server_address=FL_SERVER, client=Client())
                except Exception as e:
                    logger.warning(f"FL client disconnected/retry in 10s: {e}")
                    time.sleep(10)

        threading.Thread(target=run, daemon=True).start()
else:
    logger.info("FL disabled (FL_ENABLE=false)")

# ------------------------------------------------------------------------------
# Supervised training (policy.keras) from Envoy CSV
# ------------------------------------------------------------------------------
_train_lock = threading.Lock()
_train_status = {"running": False}

def _latest_dataset(pattern: str = TRAIN_DATA_GLOB):
    files = glob.glob(pattern)
    return max(files, key=os.path.getmtime) if files else None

def _extract_features(rows):
    """
    CSV columns:
      0 start_time, 1 client_ip, 2 method, 3 path, 4 response_code,
      5 x_waf_decision, 6 x_waf_score, 7 bytes_received, 8 bytes_sent
    """
    X_raw, y, methods = [], [], set()
    for r in rows:
        if len(r) < 7:
            continue
        method = (r[2] or "GET")[:10]
        path = r[3] or "/"
        decision = (r[5] or "allow").lower()
        try:
            score = float(r[6])
        except Exception:
            score = 0.0

        methods.add(method)
        lo = path.lower()
        feat = [
            score,
            min(len(path), 4096),
            path.count("'") + path.count('"'),
            path.count("<") + path.count(">"),
            path.count("..") + (2 if "%2e%2e" in lo else 0),
            1 if "script" in lo else 0,
            1 if "union" in lo else 0,
            1 if " or " in (" " + lo + " ") else 0,  # fixed safe check
            method,
        ]
        X_raw.append(feat)
        y.append(0 if decision == "allow" else (1 if decision.startswith("block") else 2))

    mlist = sorted(list(methods)) or ["GET"]
    m_index = {m: i for i, m in enumerate(mlist)}
    X = []
    for row in X_raw:
        m = row.pop()
        onehot = [0.0] * len(mlist)
        onehot[m_index.get(m, 0)] = 1.0
        X.append(row + onehot)
    return np.array(X, dtype="float32"), np.array(y, dtype="int32")

def _build_model(input_dim: int, classes: int = 3):
    global tf
    if tf is None:
        import importlib
        tf = importlib.import_module("tensorflow")
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(classes, activation="softmax"),
    ])
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return model

def _train_job(steps: int, dataset_glob_or_path: str | None):
    with _train_lock:
        _train_status.update({"running": True, "error": None, "started_at": time.time(), "steps": int(steps)})
        try:
            ds = _latest_dataset(dataset_glob_or_path or TRAIN_DATA_GLOB)
            if not ds:
                raise RuntimeError(f"No dataset found (glob={dataset_glob_or_path or TRAIN_DATA_GLOB})")

            with open(ds, newline="") as f:
                rows = list(csv.reader(f))

            X, y = _extract_features(rows)
            if len(y) < 50:
                raise RuntimeError(f"Too few samples to train: {len(y)}")

            epochs = max(1, int(math.ceil(steps / 50.0)))
            model = _build_model(X.shape[1], 3)
            model.fit(X, y, epochs=epochs, batch_size=64, verbose=0)

            os.makedirs(MODEL_DIR, exist_ok=True)
            model_path = os.path.join(MODEL_DIR, "policy.keras")
            model.save(model_path)

            _train_status.update({
                "running": False,
                "completed_at": time.time(),
                "samples": int(len(y)),
                "epochs": int(epochs),
                "model_path": model_path,
                "dataset": ds,
            })
        except Exception as e:
            _train_status.update({"running": False, "error": str(e)})

@app.post("/train")
@app.post("/api/train")
def api_train():
    data = request.get_json(silent=True) or {}
    steps = int(data.get("steps", 300))
    dataset = data.get("dataset")
    if _train_status.get("running"):
        return jsonify({"ok": False, "error": "training_already_running"}), 409
    th = threading.Thread(target=_train_job, args=(steps, dataset), daemon=True)
    th.start()
    return jsonify({"ok": True, "started": True, "steps": steps, "dataset": dataset or "auto"}), 202

@app.get("/train/status")
@app.get("/api/train/status")
def api_train_status():
    return jsonify(dict(_train_status))

# ------------------------------------------------------------------------------
# Evaluation (policy.keras) on a dataset
# ------------------------------------------------------------------------------
def _confusion(y_true, y_pred, classes=3):
    m = np.zeros((classes, classes), dtype=int)
    for t, p in zip(y_true, y_pred):
        m[int(t), int(p)] += 1
    return m.tolist()

@app.get("/eval")
@app.get("/api/eval")
def api_eval_get():
    # Lazy import TF for speedier startup
    global tf
    if tf is None:
        import importlib
        tf = importlib.import_module("tensorflow")

    ds = request.args.get("dataset") or _latest_dataset(TRAIN_DATA_GLOB)
    if not ds or not os.path.exists(ds):
        return jsonify({"ok": False, "error": "no_dataset"}), 404

    try:
        with open(ds, newline="") as f:
            rows = list(csv.reader(f))
    except Exception as e:
        return jsonify({"ok": False, "error": f"read_fail: {e}"}), 500

    X, y = _extract_features(rows)
    if len(y) < 1:
        return jsonify({"ok": False, "error": "empty_dataset"}), 400

    model_path = os.path.join(MODEL_DIR, "policy.keras")
    if not os.path.exists(model_path):
        return jsonify({"ok": False, "error": "no_model"}), 404

    try:
        model = tf.keras.models.load_model(model_path)
        proba = model.predict(X, verbose=0)
        pred = np.argmax(proba, axis=1)
        acc = float((pred == y).mean())
        report = {
            "ok": True,
            "dataset": ds,
            "samples": int(len(y)),
            "accuracy": acc,
            "confusion": _confusion(y, pred, 3),
            "labels": ["allow(0)", "blocked(1)", "challenge(2)"],
            "model": model_path,
        }
        try:
            with open(os.path.join(MODEL_DIR, "metrics-latest.json"), "w") as out:
                import json
                json.dump(report, out)
        except Exception:
            pass
        return jsonify(report), 200
    except Exception as e:
        return jsonify({"ok": False, "error": f"infer_error: {e}"}), 500

# ------------------------------------------------------------------------------
# Runtime prediction (policy.keras): /predict
# ------------------------------------------------------------------------------
LABELS = ["allow", "blocked", "challenge"]

def _model_and_dims():
    # Lazy TF import
    global tf
    if tf is None:
        import importlib
        tf = importlib.import_module("tensorflow")

    mdl = tf.keras.models.load_model(os.path.join(MODEL_DIR, "policy.keras"))
    in_dim = int(mdl.input_shape[-1])  # 8 core feats + N (method one-hot)
    core = 8
    onehot_len = max(1, in_dim - core)
    return mdl, core, onehot_len

def _featurize_runtime(method: str, path: str, score: float, onehot_len: int):
    method = (method or "GET")[:10]
    path = path or "/"
    lo = path.lower()
    feat = [
        float(score),
        min(len(path), 4096),
        path.count("'") + path.count('"'),
        path.count("<") + path.count(">"),
        path.count("..") + (2 if "%2e%2e" in lo else 0),
        1 if "script" in lo else 0,
        1 if "union" in lo else 0,
        1 if " or " in (" " + lo + " ") else 0,
    ]
    # We don't know the training method list at runtime; use a simple mapping:
    onehot = [0.0] * onehot_len
    idx = 0 if (onehot_len == 1 or method == "GET") else min(1, onehot_len - 1)
    onehot[idx] = 1.0
    return np.array([feat + onehot], dtype="float32")

def _predict_one(method, path, score):
    mdl, _core, ohlen = _model_and_dims()
    X = _featurize_runtime(method, path, score, ohlen)
    proba = mdl.predict(X, verbose=0)[0]
    cls = int(np.argmax(proba))
    return {
        "ok": True,
        "method": method,
        "path": path,
        "waf_score": float(score),
        "decision": LABELS[cls],
        "proba": {LABELS[i]: float(proba[i]) for i in range(len(LABELS))},
    }

@app.get("/predict")
@app.get("/api/predict")
def api_predict_get():
    method = request.args.get("method", "GET")
    path = request.args.get("path", "/")
    try:
        score = float(request.args.get("score", "0") or 0)
    except Exception:
        score = 0.0
    try:
        return jsonify(_predict_one(method, path, score))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.post("/predict")
@app.post("/api/predict")
def api_predict_post():
    data = request.get_json(silent=True) or {}
    try:
        method = data.get("method", "GET")
        path = data.get("path", "/")
        score = float(data.get("score") or 0)
        return jsonify(_predict_one(method, path, score))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400

@app.post("/predict/batch")
@app.post("/api/predict/batch")
def api_predict_batch():
    payload = request.get_json(silent=True) or {}
    items = payload.get("items") or []
    if not items:
        return jsonify({"ok": False, "error": "empty_items"}), 400
    try:
        mdl, _core, ohlen = _model_and_dims()
        Xs, raws = [], []
        for it in items:
            m = (it.get("method") or "GET")[:10]
            p = it.get("path") or "/"
            s = float(it.get("score") or 0)
            Xs.append(_featurize_runtime(m, p, s, ohlen)[0])
            raws.append((m, p, s))
        X = np.array(Xs, dtype="float32")
        proba = mdl.predict(X, verbose=0)
        out = []
        for (m, p, s), pr in zip(raws, proba):
            cls = int(np.argmax(pr))
            out.append({
                "method": m,
                "path": p,
                "waf_score": s,
                "decision": LABELS[cls],
                "proba": {LABELS[i]: float(pr[i]) for i in range(len(LABELS))}
            })
        return jsonify({"ok": True, "count": len(out), "items": out})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

# ------------------------------------------------------------------------------
# Entrypoint
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    # Kick off FL client thread if enabled
    if FL_ENABLE:
        logger.info("Starting FL client thread")
        # start_fl_client is defined only when FL_ENABLE is True
        # (avoid linter warnings by resolving name dynamically)
        globals().get("start_fl_client", lambda: None)()
    app.run(host="0.0.0.0", port=5002, debug=False)

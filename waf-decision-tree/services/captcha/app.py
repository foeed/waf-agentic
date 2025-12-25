from flask import Flask, request, jsonify
from flask_cors import CORS
from captcha.image import ImageCaptcha
import redis
import random
import string
import base64
import hashlib
import time
import logging

# Prometheus metrics
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

SERVICE_NAME = "captcha"

app = Flask(__name__)
CORS(app)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis connection
redis_client = redis.Redis(host='redis', port=6379, decode_responses=True)

# CAPTCHA configuration
CAPTCHA_LENGTH = 6
CAPTCHA_TIMEOUT = 300  # 5 minutes

# Prometheus metrics
REQS = Counter("http_requests_total", "Total HTTP requests", ["service", "endpoint", "method", "code"])
LAT  = Histogram("http_request_duration_seconds", "Request latency in seconds", ["service", "endpoint", "method"])

def generate_captcha_text():
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=CAPTCHA_LENGTH))

def generate_challenge_id():
    return hashlib.sha256(f"{time.time()}{random.random()}".encode()).hexdigest()[:16]

@app.before_request
def _before():
    request._t0 = time.time()

@app.after_request
def _after(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time() - getattr(request, "_t0", time.time())))
    except Exception:
        pass
    return resp

@app.route('/metrics', methods=['GET'])
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

@app.route('/generate', methods=['GET'])
def generate_captcha():
    try:
        text = generate_captcha_text()
        challenge_id = generate_challenge_id()

        image = ImageCaptcha(width=280, height=90)
        img_bytes = image.generate(text).read()

        redis_client.setex(f"captcha:{challenge_id}", CAPTCHA_TIMEOUT, text)

        img_base64 = base64.b64encode(img_bytes).decode('utf-8')
        logger.info(f"Generated CAPTCHA: {challenge_id}")

        return jsonify({
            'success': True,
            'challenge_id': challenge_id,
            'image': f"data:image/png;base64,{img_base64}",
            'expires_in': CAPTCHA_TIMEOUT
        })

    except Exception as e:
        logger.error(f"Error generating CAPTCHA: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/validate', methods=['POST'])
def validate_captcha():
    try:
        data = request.get_json(force=True, silent=True) or {}
        challenge_id = data.get('challenge_id')
        user_input = (data.get('response') or '').upper()

        if not challenge_id or not user_input:
            return jsonify({'success': False, 'error': 'Missing parameters'}), 400

        stored_text = redis_client.get(f"captcha:{challenge_id}")
        if not stored_text:
            return jsonify({'success': False, 'error': 'Invalid or expired challenge'}), 400

        is_valid = stored_text == user_input

        if is_valid:
            redis_client.delete(f"captcha:{challenge_id}")
            token = hashlib.sha256(f"{challenge_id}{time.time()}".encode()).hexdigest()
            redis_client.setex(f"validated:{token}", 3600, "true")
            logger.info(f"CAPTCHA validated: {challenge_id}")
            return jsonify({'success': True, 'token': token, 'message': 'CAPTCHA validated successfully'})
        else:
            logger.warning(f"CAPTCHA validation failed: {challenge_id}")
            return jsonify({'success': False, 'error': 'Invalid CAPTCHA response'}), 400

    except Exception as e:
        logger.error(f"Error validating CAPTCHA: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/verify_token', methods=['POST'])
def verify_token():
    try:
        data = request.get_json(force=True, silent=True) or {}
        token = data.get('token')
        if not token:
            return jsonify({'success': False, 'error': 'Missing token'}), 400

        is_valid = redis_client.get(f"validated:{token}") == "true"
        return jsonify({'success': is_valid})

    except Exception as e:
        logger.error(f"Error verifying token: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': SERVICE_NAME})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)

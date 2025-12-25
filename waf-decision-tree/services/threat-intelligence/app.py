import os, re, json, time, hashlib, ipaddress, logging
from datetime import datetime
import requests
import redis
from flask import Flask, request, jsonify
import statistics
import statistics
from flask_cors import CORS

# Prometheus
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

# Qdrant
from qdrant_client import QdrantClient
from qdrant_client.http.models import VectorParams, Distance, PointStruct, FieldCondition, MatchValue
from uuid import uuid4

SERVICE_NAME = "threat_intelligence"
VEC_DIM = 10
QDRANT_COLLECTION = os.getenv("QDRANT_COLLECTION", "waf_requests_v1")
QDRANT_HOST = os.getenv("QDRANT_HOST", "qdrant")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))

app = Flask(__name__)
CORS(app)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis
redis_client = redis.Redis(host=os.getenv('REDIS_HOST','redis'), port=6379, decode_responses=True)

# Qdrant client
qclient = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, timeout=3.0)

# Prom metrics
REQS = Counter("http_requests_total","Total HTTP requests",["service","endpoint","method","code"])
LAT  = Histogram("http_request_duration_seconds","Request latency",["service","endpoint","method"])
ANALYSES = Counter("ti_analyses_total","Analyses processed",["recommendation"])
SCORE_HIST = Histogram("ti_threat_score","Threat score",buckets=[0,0.1,0.3,0.5,0.8,1.0])

@app.before_request
def _b(): request._t0 = time.time()
@app.after_request
def _a(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time()-getattr(request,"_t0",time.time())))
    except Exception: pass
    return resp

@app.route('/metrics') 
def metrics(): return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

# -------- Threat patterns (same as before, trimmed for brevity) ----------
THREAT_PATTERNS = {
    'sql_injection': [r"union.*select", r"select.*from", r"insert.*into", r"delete.*from", r"drop.*table", r"update.*set", r"or\s+1\s*=\s*1", r";\s*--", r"exec(\s|\()+", r"xp_cmdshell", r"sp_executesql"],
    'xss': [r"<script[^>]*>.*?</script>", r"<iframe[^>]*>.*?</iframe>", r"javascript:", r"on\w+\s*=", r"<img[^>]*onerror[^>]*>", r"alert\s*\(", r"prompt\s*\(", r"confirm\s*\(", r"eval\s*\(", r"document\.cookie", r"window\.location"],
    'path_traversal': [r"\.\./", r"\.\.", r"%2e%2e%2f", r"%252e%252e%252f", r"\.\.%2f", r"%2e%2e/", r"etc/passwd", r"windows/system32"],
    'command_injection': [r";\s*(ls|cat|whoami|wget|curl)", r"\|\s*nc", r"`.*`", r"\$\(.*\)", r"&&\s*", r"\|\|\s*"],
    'xxe': [r"<!DOCTYPE[^>]*\[.*\]>", r"<!ENTITY", r"SYSTEM\s+[\"']file:", r"SYSTEM\s+[\"']http:", r"<!ELEMENT"],
    'ldap_injection': [r"\*\|", r"\(\|\(", r"\)\|\)", r"[\(\)=\*]"]
}

BAD_IP_LISTS = [
    "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "https://www.spamhaus.org/drop/drop.txt",
]

REQ_SUSPICIOUS_UA = ['sqlmap','nikto','nmap','burp','metasploit']

def ensure_qdrant():
    try:
        cols = qclient.get_collections().collections
        names = {c.name for c in cols}
        if QDRANT_COLLECTION not in names:
            qclient.recreate_collection(
                collection_name=QDRANT_COLLECTION,
                vectors_config=VectorParams(size=VEC_DIM, distance=Distance.COSINE)
            )
            logger.info(f"Created Qdrant collection: {QDRANT_COLLECTION} (dim={VEC_DIM})")
    except Exception as e:
        logger.warning(f"Qdrant ensure failed: {e}")

ensure_qdrant()

class ThreatIntelligence:
    def __init__(self):
        self.load_threat_data()

    def load_threat_data(self):
        try:
            if not redis_client.exists("bad_ips_loaded"):
                self.load_bad_ips()
                redis_client.setex("bad_ips_loaded", 86400, "true")
        except Exception as e:
            logger.error(f"Error loading threat data: {e}")

    def load_bad_ips(self):
        bad_ips = set()
        for url in BAD_IP_LISTS:
            try:
                r = requests.get(url, timeout=10)
                for line in r.text.splitlines():
                    line=line.strip()
                    if not line or line.startswith('#'): continue
                    ip = (line.split()[0]).strip()
                    try: ipaddress.ip_address(ip); bad_ips.add(ip)
                    except Exception: pass
            except Exception as e:
                logger.warning(f"Failed to load IPs from {url}: {e}")
        if bad_ips:
            redis_client.sadd("bad_ips", *list(bad_ips))
        logger.info(f"Loaded {len(bad_ips)} bad IPs")

    def featurize(self, data):
        """10-D vector aligned with RL-style features."""
        vec = [0.0]*10
        vec[0] = float(data.get('threat_score', 0.0) or 0.0)
        path = (data.get('path') or '')
        body = (data.get('content') or '').lower()
        vec[1] = min(len(path), 200)/200.0
        vec[2] = 1.0 if re.search(r"select|union|drop|--|\bor\b\s*1\s*=\s*1", (path+body), re.I) else 0.0
        vec[3] = 1.0 if re.search(r"<script|onerror|javascript:", (path+body), re.I) else 0.0
        vec[4] = float((data.get('request_rate') or 0.0))/100.0
        vec[5] = 1.0 if data.get('is_authenticated', False) else 0.0
        vec[6] = float(data.get('ip_reputation', 0.0) or 0.0)
        vec[7] = 1.0 if data.get('has_captcha_token', False) else 0.0
        vec[8] = float(data.get('previous_violations', 0) or 0)/10.0
        vec[9] = float(data.get('session_age', 0.0) or 0.0)/3600.0
        return vec

    def calculate_threat_score(self, data):
        score = 0.0; reasons=[]
        ip = data.get('ip')
        if ip and redis_client.sismember("bad_ips", ip): score += 0.5; reasons.append("Bad IP reputation")
        # simple rate heuristic
        if ip:
            k=f"rate:{ip}"; cur=redis_client.incr(k)
            if cur==1: redis_client.expire(k, 60)
            if cur>100: score+=0.3; reasons.append("Rate limit exceeded")
        content = (data.get('content','') or '')
        for att, pats in THREAT_PATTERNS.items():
            for p in pats:
                if re.search(p, content, re.I):
                    score += 0.7; reasons.append(f"{att} pattern detected"); break
        ua = (data.get('user_agent') or '').lower()
        for s in REQ_SUSPICIOUS_UA:
            if s in ua: score+=0.4; reasons.append(f"Suspicious user agent: {s}"); break
        if (data.get('method','GET') or '').upper() not in ['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS']:
            score+=0.2; reasons.append("Unusual HTTP method")
        return min(score,1.0), reasons

ti = ThreatIntelligence()

def recommend(score: float) -> str:
    if score >= 0.8: return "BLOCK"
    if score >= 0.5: return "CHALLENGE"
    if score >= 0.3: return "MONITOR"
    return "ALLOW"

def upsert_qdrant(vector, payload):
    try:
        qclient.upsert(
            collection_name=QDRANT_COLLECTION,
            points=[PointStruct(id=str(uuid4()), vector=vector, payload=payload)]
        )
    except Exception as e:
        logger.warning(f"Qdrant upsert failed: {e}")

@app.route('/analyze', methods=['POST'])
def analyze_request():
    try:
        data = request.get_json(force=True, silent=True) or {}
        score, reasons = ti.calculate_threat_score(data)
        rec = recommend(score)
        vec = ti.featurize({**data, "threat_score": score})
        if os.getenv("QDRANT_SIM_BOOST","0") == "1":
            b = _similarity_boost(vec, limit=int(os.getenv("QDRANT_SIM_K","5")), min_sim=float(os.getenv("QDRANT_SIM_THRESH","0.70")), max_boost=float(os.getenv("QDRANT_SIM_MAXBOOST","0.30")))
            if b > 0:
                score = min(1.0, score + b)

        if os.getenv("QDRANT_SIM_BOOST","0") == "1":
            b = _similarity_boost(vec, limit=int(os.getenv("QDRANT_SIM_K","5")), min_sim=float(os.getenv("QDRANT_SIM_THRESH","0.70")), max_boost=float(os.getenv("QDRANT_SIM_MAXBOOST","0.30")))
            if b > 0:
                score = min(1.0, score + b)

        analysis_id = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]
        payload = {
            "ip": data.get('ip'),
            "method": data.get('method'),
            "path": data.get('path') or data.get('url') or data.get('content','')[:120],
            "user_agent": data.get('user_agent'),
            "threat_score": score,
            "decision": rec,
            "reasons": reasons,
            "ts": datetime.utcnow().isoformat()
        }
        # Cache + Qdrant
        redis_client.setex(f"analysis:{analysis_id}", 3600, json.dumps(payload))
        upsert_qdrant(vec, payload)

        SCORE_HIST.observe(score); ANALYSES.labels(rec).inc()
        logger.info(f"TI: score={score:.2f} rec={rec} reasons={reasons}")
        return jsonify({'success': True, 'analysis_id': analysis_id, 'threat_score': score, 'reasons': reasons, 'recommendation': rec})
    except Exception as e:
        logger.exception("Error analyzing")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/similar', methods=['POST'])
def similar():
    """Body: { request: {...fields...} } OR { vector: [...] }, optional: limit, decision ('ALLOW'|'BLOCK'|...), score_min, score_max"""
    try:
        body = request.get_json(force=True, silent=True) or {}
        limit = int(body.get('limit', 5))
        decision_filter = body.get('decision')
        score_min = body.get('score_min'); score_max = body.get('score_max')

        if 'vector' in body and isinstance(body['vector'], list):
            query_vec = body['vector']
            if len(query_vec) != VEC_DIM:
                return jsonify({'success': False, 'error': f'vector must be length {VEC_DIM}'}), 400
        else:
            req = body.get('request', {})
            score = float(req.get('threat_score', 0.0) or 0.0)
            query_vec = ti.featurize({**req, "threat_score": score})

        q_filter = None
        must = []
        if decision_filter:
            must.append(FieldCondition(key="decision", match=MatchValue(value=decision_filter)))
        if score_min is not None:
            must.append({"key":"threat_score","range":{"gte":float(score_min)}})
        if score_max is not None:
            must.append({"key":"threat_score","range":{"lte":float(score_max)}})
        if must:
            q_filter = {"must": must}

        res = qclient.search(
            collection_name=QDRANT_COLLECTION,
            query_vector=query_vec,
            limit=limit,
            with_payload=True,
            score_threshold=None,
            query_filter=q_filter
        )
        out = []
        for p in res:
            out.append({
                "id": str(p.id),
                "score": float(p.score),
                "payload": p.payload
            })
        return jsonify({'success': True, 'neighbors': out})
    except Exception as e:
        logger.exception("Error in /similar")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    # Quick check Qdrant collection exists
    try:
        ensure_qdrant()
        return jsonify({'status': 'healthy', 'service': SERVICE_NAME, 'qdrant_collection': QDRANT_COLLECTION})
    except Exception as e:
        return jsonify({'status': 'degraded', 'error': str(e)}), 200

if __name__ == '__main__':
    ensure_qdrant()
    app.run(host='0.0.0.0', port=5001, debug=False)

def _similarity_boost(vec, limit=5, min_sim=0.70, max_boost=0.30):
    """Look up neighbors; if most are prior BLOCKs and similarity high, return boost amount."""
    try:
        res = qclient.search(
            collection_name=QDRANT_COLLECTION,
            query_vector=vec,
            limit=limit,
            with_payload=True
        )
        if not res: return 0.0
        sims = []
        blocks = 0
        for p in res:
            sims.append(float(p.score))
            if (p.payload or {}).get("decision") == "BLOCK":
                blocks += 1
        if not sims: return 0.0
        sim = statistics.median(sims)
        ratio_block = blocks / max(1, len(res))
        if sim >= min_sim and ratio_block >= 0.6:
            # scale boost by similarity and block ratio, cap at max_boost
            return min(max_boost, (sim - min_sim) * 0.75 + (ratio_block - 0.6) * 0.5)
        return 0.0
    except Exception:
        return 0.0

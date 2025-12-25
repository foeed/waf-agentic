#!/usr/bin/env bash
set -euo pipefail
RL="http://localhost:5002"; EP=${1:-200}
echo "Episodes: $EP"
for i in $(seq 1 "$EP"); do
  ts=$(awk 'BEGIN{srand(); print rand()}'); rep=$(awk 'BEGIN{srand(); print int(100*rand())}')
  body=$(cat <<JSON
{"request_id":"ep-$i","threat_score":$ts,"path":"/login","content":"foo","request_rate":$rep,
 "is_authenticated":false,"ip_reputation":0.2,"has_captcha_token":false,"previous_violations":1,"session_age":10}
JSON
)
  dec=$(curl -fsS -X POST "$RL/decide" -H 'Content-Type: application/json' -d "$body")
  id=$(echo "$dec" | sed -n 's/.*"decision_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
  case $((RANDOM%5)) in 0) fb='{"true_positive":true}';; 1) fb='{"false_positive":true}';; 2) fb='{"false_negative":true}';; *) fb='{}';; esac
  curl -fsS -X POST "$RL/feedback" -H 'Content-Type: application/json' -d "{\"decision_id\":\"$id\",\"feedback\":$fb}" >/dev/null
done
curl -fsS "$RL/metrics" | egrep 'rl_replay_memory_size|rl_feedback_reward|rl_decisions_total' | head

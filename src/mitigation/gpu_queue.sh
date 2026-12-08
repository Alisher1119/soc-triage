#!/usr/bin/env bash
# Runs the GPU jobs one after another once the GPU is free. Logs: executed/queue_*.log
set -u
cd "$(dirname "$0")/../.."
PY=/e/research/.shared/venv/Scripts/python.exe
export RESEARCH='E:\research' PYTHONIOENCODING=utf-8
L=executed
until grep -q '^exit=' $L/run_20261208_size.log 2>/dev/null; do sleep 120; done     # large-model notebook run
until grep -q '^hf exit=' $L/hf_qwen3_4b.log 2>/dev/null; do sleep 60; done         # Qwen3-4B weights
echo "start $(date)" > $L/queue_status.log
$PY src/analysis/machine_check.py > $L/queue_machine_check.log 2>&1; echo "machine_check exit=$? $(date)" >> $L/queue_status.log
# free the GPU: unload every Ollama model
for m in $(curl -s http://127.0.0.1:11434/api/ps | $PY -c "import json,sys;[print(x['name']) for x in json.load(sys.stdin).get('models',[])]"); do
  curl -s http://127.0.0.1:11434/api/generate -d "{\"model\":\"$m\",\"keep_alive\":0}" > /dev/null; done
$PY src/mitigation/train_lora.py --max-steps 3 --out smoke > $L/queue_smoke.log 2>&1; echo "smoke exit=$? $(date)" >> $L/queue_status.log
$PY src/mitigation/eval_cf.py > $L/queue_eval_base.log 2>&1; echo "eval_base exit=$? $(date)" >> $L/queue_status.log
$PY src/mitigation/train_lora.py --out qwen3-4b-crt > $L/queue_train.log 2>&1; echo "train exit=$? $(date)" >> $L/queue_status.log
$PY src/mitigation/eval_cf.py --adapter qwen3-4b-crt > $L/queue_eval_crt.log 2>&1; echo "eval_crt exit=$? $(date)" >> $L/queue_status.log
echo "done $(date)" >> $L/queue_status.log

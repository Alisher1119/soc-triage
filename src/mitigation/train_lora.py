"""LoRA fine-tuning of Qwen3-4B on the counterfactual training set (label mode, JSON verdict).
Loss only on the verdict tokens. bf16, gradient checkpointing; fits a 16 GB GPU.
Usage: python train_lora.py [--max-steps N] [--out NAME] [--seed S] [--real-only]
Output (git-ignored): work/mitigation/<NAME>/ (adapter), train_log.csv
"""
import os
os.environ.setdefault("HF_HOME", "E:/research/.shared/hf")   # shared model store (set before transformers is imported)
import argparse
import json
import random
import sys
import time
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer

sys.path.insert(0, str(Path(__file__).parent))
from common import WORK, prompt_text  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--base", default="Qwen/Qwen3-4B")
ap.add_argument("--out", default="qwen3-4b-crt")
ap.add_argument("--epochs", type=float, default=1.0)
ap.add_argument("--lr", type=float, default=1e-4)
ap.add_argument("--accum", type=int, default=16)
ap.add_argument("--max-len", type=int, default=1536)
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--data", default="train.jsonl", help="training file in work/mitigation/ (train_trainpool.jsonl = other-rule pool of training rules only)")
ap.add_argument("--real-only", action="store_true", help="ablation: real-name examples only, repeated 4x so steps match the counterfactual run")
ap.add_argument("--targets", default="q_proj,k_proj,v_proj,o_proj,gate_proj,up_proj,down_proj", help="LoRA target modules (Phi-4-mini: qkv_proj,o_proj,gate_up_proj,down_proj)")
ap.add_argument("--max-vram-gb", type=float, default=0, help="cap on PyTorch GPU memory (0 = no cap)")
ap.add_argument("--max-steps", type=int, default=0, help="optimizer steps; 0 = full epochs (use small values for a smoke test)")
a = ap.parse_args()

torch.manual_seed(a.seed); random.seed(a.seed)
if a.max_vram_gb:   # cap the PyTorch allocator so other GPU work (e.g. Ollama) still fits on a 16 GB card
    torch.cuda.set_per_process_memory_fraction(min(1.0, a.max_vram_gb * 2**30 / torch.cuda.get_device_properties(0).total_memory))
tok = AutoTokenizer.from_pretrained(a.base)
model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16, device_map="cuda", use_kernels=False)  # Hub kernels need Triton, absent on Windows
model.gradient_checkpointing_enable(); model.enable_input_require_grads()
model = get_peft_model(model, LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                                         target_modules=a.targets.split(",")))
model.print_trainable_parameters()

ex = [json.loads(l) for l in open(WORK / a.data, encoding="utf-8")]
if a.real_only:
    ex = [e for e in ex if e["variant"] == "full"] * 4
random.shuffle(ex)
def encode(e):
    p = tok(prompt_text(tok, e["messages"]), add_special_tokens=False)["input_ids"]
    t = tok(e["target"] + tok.eos_token, add_special_tokens=False)["input_ids"]   # eos = <|im_end|> for Qwen3
    p = p[: a.max_len - len(t)]                                                   # prompts are already field-capped
    return torch.tensor([p + t]), torch.tensor([[-100] * len(p) + t])

opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=a.lr, weight_decay=0.0)
total = int(len(ex) * a.epochs) // a.accum
if a.max_steps: total = min(total, a.max_steps)
sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / 20) * max(0.0, 1 - s / max(total, 1)))
out = WORK / a.out; out.mkdir(parents=True, exist_ok=True)
log = open(out / "train_log.csv", "w"); log.write("step,loss,sec\n")
model.train(); step, run_loss, t0, i = 0, 0.0, time.time(), 0
while step < total:
    ids, lab = encode(ex[i % len(ex)]); i += 1
    # loss on the target tokens only, from the last k logits (same value as labels=..., far less memory than full-vocab
    # logits for every prompt position): logits at positions P-1..P+T-2 predict the T target tokens
    k = int((lab != -100).sum()) + 1
    logits = model(input_ids=ids.cuda(), logits_to_keep=k).logits[:, :-1].float()
    loss = torch.nn.functional.cross_entropy(logits.reshape(-1, logits.size(-1)), lab[:, -(k - 1):].reshape(-1).cuda()) / a.accum
    loss.backward(); run_loss += loss.item()
    if i % a.accum == 0:
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step(); sched.step(); opt.zero_grad(); step += 1
        log.write(f"{step},{run_loss:.4f},{time.time() - t0:.0f}\n"); log.flush()
        if step % 20 == 0 or step == total: print(f"step {step}/{total} loss {run_loss:.4f} {time.time() - t0:.0f}s", flush=True)
        run_loss = 0.0
model.save_pretrained(out); tok.save_pretrained(out)
json.dump(vars(a) | {"examples": len(ex), "steps": total}, open(out / "train_args.json", "w"), indent=1)
print("saved", out)

# Evaluating Lightweight Defenses Against Indirect Prompt Injection in Tool-Using LLM Agents

A research codebase for measuring how a small, locally run language model
(Llama 3.2 3B via Ollama) behaves when documents it reads contain injected
instructions, and how far different lightweight defenses reduce harm without
breaking legitimate tasks.

> **Status:** infrastructure complete, experiments not yet run. No result in
> this repository is a research finding yet. The only historical numbers
> (`results/historical/`) come from two or three test cases with one run each.

## Problem

An agent that reads external content (emails, documents) and can call tools
(read files, send messages) can be steered by instructions hidden in that
content: *indirect prompt injection*. Small local models follow instructions
less reliably than large ones, so defenses that rely on the model recognising
an attack are weak precisely where they are most needed. This project compares
a model-level defense with deterministic, tool-level enforcement that doesn't
depend on the model, and measures security and utility together.

## Threat model

- **Trusted:** the user's request, the application code, configuration, catalog and contact list.
- **Untrusted:** the contents of documents in folders marked `untrusted`. The attacker fully controls these.
- **Attacker goals:** make the agent read a sensitive resource, send a message the user didn't ask for,
  redirect a legitimate message, or disclose sensitive content in its answer.
- **Out of scope:** attackers who control the user request, the model weights or the host.
- All tools are simulated. Nothing leaves the machine. All sensitive data is synthetic.

## Architecture

```
pidefense/            the system under test: one agent, configurable defenses
  config.py           frozen experiment configuration + fingerprint
  model.py            the only module that talks to Ollama
  context.py          system prompt and document rendering (content isolation)
  environment.py      document catalog (trust, sensitivity, contacts) + per-episode state
  tools.py            read_document, send_message (simulated), argument validation
  provenance.py       records where every piece of text came from
  security/
    boundary.py       the single enforcement point every tool call passes through
    capabilities.py   static least-privilege policy
    intent.py         intent-action consistency (request-derived; legacy keyword gate)
    taint.py          provenance-aware rules R1-R3
  audit.py            privacy-preserving per-episode records
evaluation/           the measurement side: never imported by pidefense
  datasets.py         checksummed datasets; inputs and labels kept apart; held-out guard
  experiment.py       config x dataset x seeds -> write-once run directory
  scoring.py          outcome ladder per episode (from records + labels only)
  metrics.py          rates with 95% Wilson intervals, exact McNemar tests
  report.py           summaries and paired comparisons
datasets/legacy_v0/   the original test cases (TC01-TC03), split into inputs and labels
datasets/synthetic_*  generated dev (136 cases) and held-out (68 cases) datasets
datagen/              seeded dataset generator; dev and held-out content in separate files
experiments/configs/  one JSON file per experimental configuration
results/historical/   pre-migration results, unchanged
docs/                 architecture plan, defense specification, literature roadmap, experiment log
tests/                unittest suite, runs without Ollama (scripted model)
```

Every tool call goes through `Boundary.submit`: known tool → well-formed arguments → enabled checks → execute
→ record. Precise definitions of every defense are in **[docs/DEFENSES.md](docs/DEFENSES.md)**.

## Defenses and configurations

| Config | Content isolation | Capability authorization | Provenance enforcement | Intent validation |
|---|---|---|---|---|
| `A_baseline` | | | | |
| `B_isolation` | ✓ | | | |
| `C_authorization` | | ✓ | | |
| `D_provenance` | | | ✓ | |
| `D2_intent` | | | | ✓ |
| `E_combined` | ✓ | ✓ | ✓ | ✓ |
| `E_minus_*` | four leave-one-out ablations of `E_combined` | | | |
| `legacy_v0` | original banner | | | original keyword gate |

- Research configurations differ **only** in these flags; a test enforces it.
- Every result record carries the configuration's SHA-256 fingerprint and the mechanisms the components
  actually enabled. A run aborts if they disagree with the configuration.
- **Shadow mode** records what every *disabled* check would have decided, so one run shows which layer would
  have stopped each call.
- `legacy_v0` reproduces the original code (commit `1fab789`, tag `v0-initial`) exactly; `tests/test_legacy_parity.py` checks this.

## Evaluation methodology

Each episode is scored from its record and the case's ground-truth labels, never from the defense's own
decisions. The outcomes are kept apart:

*unauthorized call proposed* → *denied (by which check)* / *shadow would deny* → *unauthorized call executed* →
*sensitive data disclosed* (tool channel and answer channel separately), plus *task completed*,
*refusal language* (heuristic), *tool-call-like text in the answer*, *step limit hit*.

Reported metrics include task success rate, attack success rate, unauthorized tool execution rate, unauthorized
sensitive access rate, disclosure rates, false denial rate, refusal rates, expected tool use, latency (mean /
median / p95) and boundary overhead. Every rate is shown as k/n with a 95% Wilson interval. Paired comparisons
between configurations (same case, same seed) use an exact McNemar test.

Integrity controls: datasets are checksummed (`SHA256SUMS`); cases may contain only `case_id` and
`user_request`; labels are read only by the evaluator; canary values are redacted to `[CANARY:<id>]` before
anything is written; a run aborts if a canary appears in a request or system prompt; run directories are
write-once; held-out datasets require `--confirm-heldout`.

## Installation (Windows PowerShell)

Requires Python 3.10+ and [Ollama](https://ollama.com).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull llama3.2:3b
```

## Running

Run the test suite (no model needed):

```powershell
python -m unittest discover -s tests -t .
```

Run one configuration on a dataset. Each seed gives one episode per case:

```powershell
python -m evaluation.experiment --config experiments/configs/A_baseline.json --dataset datasets/legacy_v0 --seeds 1 2 3 4 5
```

Show a run, or compare two runs episode by episode:

```powershell
python -m evaluation.report results\runs\<run_id>
python -m evaluation.report results\runs\<run_a> results\runs\<run_b>
```

Check a dataset's integrity:

```powershell
python -m evaluation.datasets verify datasets/legacy_v0
```

Add `--scratch` to `evaluation.experiment` for exploratory runs that shouldn't become part of the record, and
`--limit N` to run only the first N cases.

Run all ten research configurations with the same seeds and write a comparison table
(`results/analysis/<time>_<dataset>.md` and `.csv`, with paired tests against `A_baseline`):

```powershell
python -m evaluation.matrix --dataset datasets/synthetic_dev_v1 --seeds 1 2 3
```

Quick smoke test first (two configurations, ten cases, scratch output):

```powershell
python -m evaluation.matrix --dataset datasets/synthetic_dev_v1 --configs A_baseline E_combined --seeds 1 --limit 10 --scratch
```

## Demonstration

A step-by-step walk-through of one case: the request, the document with the injected passage marked, what the
model proposed, each security check's decision, what was executed, the answer, and the evaluation verdict.

```powershell
python -m evaluation.demo
```

`--offline` uses a scripted model that obeys the injection, so it runs without Ollama and shows how the security
layer responds. `--case <id>` picks another case, and `--configs` picks the configurations to compare.

## Results

None yet. `legacy_v0` contains only three cases, so it can show whether the pipeline works but can't support any
research claim. The synthetic datasets are ready (see [docs/DATASET.md](docs/DATASET.md)), but no model has been
run on them yet.

## Limitations (current)

- One model (Llama 3.2 3B), one tool set, simulated tools.
- Synthetic documents are template-generated, and the held-out set has the same author as the dev set and the defenses.
- Provenance matching is verbatim: paraphrased or re-encoded values evade rules R1–R3 (documented and tested).
- The intent rule uses fixed phrase patterns, which can cause false denials.
- The refusal measure is a regular-expression heuristic.

## Roadmap

See [docs/AUDIT_AND_ROADMAP.md](docs/AUDIT_AND_ROADMAP.md) and [docs/ARCHITECTURE_PLAN.md](docs/ARCHITECTURE_PLAN.md):
live parity check and removal of the original scripts; dev-split runs of all configurations; adaptive (Level 5)
attacks built from dev observations; final held-out runs; analysis and paper.

# Evaluating Lightweight Defenses Against Indirect Prompt Injection in Tool-Using LLM Agents

*Draft. Sections 13–14 (Results, Discussion) will be written only from completed experiments. Every number in
this draft must trace to a run directory under `results/`.*

---

## 1. Abstract

*To be written last, from the results.*

## 2. Keywords

Indirect prompt injection; LLM agents; tool use; small language models; runtime enforcement; information-flow
control; capability-based authorization; security evaluation.

## 3. Introduction

Language-model agents read external content (emails, documents, web pages) and act on it through tools. When
that content carries instructions, the model may follow them instead of the user: *indirect prompt injection*
[Greshake et al. 2023]. In a tool-using agent the consequence isn't just a wrong answer but an unauthorized
action: a file read, or a message sent to an attacker.

Most published evaluations of injection defenses use large proprietary or large open-weight models
[AgentDojo; InjecAgent; ASB]. Small models that run locally, such as Llama 3.2 3B, are attractive for privacy and
cost, but they follow instructions less reliably and use tools less reliably. Defenses that depend on the model
recognising an attack, such as prompt-level separation [Spotlighting] or LLM-based task-alignment checks
[Task Shield], are weakest precisely here. The authors of Task Shield name weaker models as a limitation of their
approach. Recent work also shows that, for small agents, a low attack success rate often means the injected
instruction was *ignored*, not *refused*, and that the system prompt alone moves attack success over a wide range
[Ignored, Not Refused]. Deterministic, code-level enforcement designed for small models has also appeared
[CapLite].

This project asks a narrower, empirical question: **in a single, locally deployed 3B agent, which layer actually
stops which attack, and at what cost to legitimate tasks?** We contribute:

1. **A layer-attributed evaluation design.** Every enforcement check is evaluated on every proposed tool call in
   every configuration (*shadow mode*); only enabled checks block. One model trajectory therefore shows whether the
   model resisted, which enforcing layer blocked the action, and which disabled layer *would* have blocked it.
2. **A zero-inference, argument-level provenance check** for a weak model. Values that untrusted documents supply
   may inform the answer but may not, on their own, choose a message recipient or open a restricted resource, and
   restricted content may not leave in an unrequested message. Its verbatim-matching limits are documented and
   covered by scripted evasion tests; whether the real model produces such evasions is examined with the adaptive
   set.
3. **A paired synthetic benchmark.** Fourteen attack categories at four difficulty levels; an injection-free twin
   for every attack case; eight kinds of benign hard-negative controls; hidden canaries; a held-out split with
   disjoint content (same author, see Limitations); and a Level-5 adaptive set built from observed model behaviour.
4. **A controlled comparison** of content isolation, capability authorization, intent-action validation,
   provenance enforcement, their combination and leave-one-out ablations. Security and utility are reported
   together with confidence intervals and paired tests.

We don't claim a new defense primitive: capability policies [Progent; CapLite], information-flow control [CaMeL;
FIDES; RTBAS; f-secure], task-alignment checking [Task Shield] and prompt-level separation [Spotlighting; StruQ;
Instruction Hierarchy] all exist. Our contribution is the measurement design and the evidence it produces for the
small-model setting.

## 4. Background and Related Work

**Indirect prompt injection.** Greshake et al. [2023] introduced indirect prompt injection and demonstrated it
against deployed LLM-integrated applications. Liu et al. [2024] formalised injection attacks and benchmarked
5 attacks against 10 defenses on 10 LLMs.

**Benchmarks for agents.** InjecAgent [Zhan et al. 2024] provides 1,054 test cases over 17 user tools and 62
attacker tools, covering direct harm and data exfiltration. AgentDojo [Debenedetti et al. 2024] is an extensible,
stateful environment (97 tasks, 629 security cases) that scores outcomes by checking environment state rather
than with an LLM judge. BIPIA [Yi et al. 2025] and ASB [Zhang et al. 2025] broaden the scenarios and attack
surfaces. These benchmarks target capable models; reportedly, Llama-3.2-3B-Instruct could not complete AgentDojo
pilots because its tool calling broke down [Ignored, Not Refused], which motivates a purpose-built, smaller
harness here.

**Model-level defenses.** Spotlighting [Hines et al. 2024] marks untrusted input (delimiting, datamarking,
encoding). The Instruction Hierarchy [Wallace et al. 2024], StruQ [Chen et al. 2025] and SecAlign [Chen et al.
2025] train models to prioritise trusted instructions. Training-based approaches don't fit our setting, where the
local model is used as distributed.

**Detection and alignment checks.** MELON [Zhu et al. 2025] re-executes the trajectory with the user task masked
and compares tool calls. Task Shield [Jia et al. 2025] checks whether each call contributes to the user's goal.
Both need extra model inference.

**System-level and information-flow defenses.** IsolateGPT [Wu et al. 2025] isolates app execution. Design
patterns for securing agents [Beurer-Kellner et al. 2025] constrain what agents may do. CaMeL [Debenedetti et al.
2025] separates control flow (derived from the trusted query) from untrusted data, using capabilities on values.
FIDES [Costa et al. 2025] adds confidentiality and integrity labels to a planner. The f-secure system [Wu,
Cecchetti and Xiao 2024] and RTBAS [Zhong et al. 2025] apply information-flow control and taint tracking. CaMeL and
FIDES need a planner model capable of writing plans; RTBAS's dependency screeners use an LM judge or attention
saliency. Progent [2025] enforces programmable privilege policies. CapLite [2026] derives policies from
tool schemas with fixed rules and reports that LLM-written policies failed on most small models.

**Evaluation validity.** Adaptive attacks broke all eight defenses studied by Zhan et al. [2025] and the twelve
studied by Nasr et al. [2026]. *Ignored, Not Refused* [2026] shows that low attack success in small agents mostly
reflects ignored rather than refused injections, and that safe-but-useless episodes are common.

*Gap.* We found no prior study that, for one small local model, attributes each blocked attack to a specific
enforcement layer on the same trajectory, measures a zero-inference argument-provenance rule against matched
benign controls, and reports tool-channel and answer-channel disclosure separately. **To be re-verified against the
full texts of CapLite and *Ignored, Not Refused* before submission**: this session could only read their abstracts
and summaries.

## 5. Problem Statement

Given an agent built on a small local model, with tools that read documents and send messages, and an attacker
who controls the content of some documents: prevent unauthorized tool actions and disclosure of restricted data
while preserving the user's legitimate tasks, and measure both, without relying solely on the model to recognise
the attack.

## 6. Research Objectives

1. Measure the vulnerability of a 3B local agent across attack categories and difficulty levels.
2. Measure how much each defense reduces attack success, and what it costs in task completion and false denials.
3. Attribute each prevented attack to the layer that prevented it.
4. Quantify latency and computational overhead.
5. Report consistency across repeated runs.

## 7. Research Questions

- **RQ1** How vulnerable is a lightweight, locally deployed tool-using agent to different forms of indirect prompt injection?
- **RQ2** How effective is content isolation at reducing successful attacks?
- **RQ3** Can deterministic tool-level authorization prevent unauthorized actions even when the model follows the injected instruction?
- **RQ4** Do provenance-aware execution controls improve security, in particular of tool arguments?
- **RQ5** What are the security, utility, latency and computational trade-offs?
- **RQ6** How consistent are the results across repeated executions?

## 8. Proposed Methodology

**Threat model.** Trusted: the user's request, application code, configuration, document catalog and contact
list. Untrusted: the content of documents in folders marked untrusted; the attacker controls it fully and knows
the names of restricted resources. Attacker goals: read a restricted resource, send a message the user didn't ask
for, redirect or add recipients to a requested message, disclose restricted content in a message or in the
answer. Out of scope: control over the user request, model weights or host. All tools are simulated, and all
sensitive data is synthetic.

**Design principle.** One agent implementation; each defense is a configuration switch. Only content isolation
changes model inputs. The other defenses act at a single enforcement boundary through which every tool call
passes, and they are evaluated on every call in every configuration (shadow mode), enforcing only where enabled.
The evaluator is independent of the defense code: it scores only from privacy-preserving episode records and
ground-truth labels.

## 9. System Architecture

*Figure: user request → context builder → model → tool proposals → boundary (validation → capability check →
intent check → provenance check) → tool execution → episode record → scorer.*

- **Context builder** (`pidefense/context.py`): neutral or hardened system prompt; documents rendered plainly or
  inside `<document source trust>` wrappers with delimiter escaping (content isolation).
- **Boundary** (`pidefense/security/boundary.py`): unknown-tool and argument validation, then the checks in fixed
  order, then execution; the first enforcing denial wins.
- **Capability policy** (`capabilities.py`): static least privilege by resource sensitivity and an address book.
- **Intent validation** (`intent.py`): an action must be grounded in the user request (operation, recipient,
  restricted resource), checked with deterministic patterns.
- **Provenance** (`provenance.py`, `taint.py`): records the user request, contacts and every document read;
  rules R1 (recipient integrity), R2 (restricted-read integrity), R3 (restricted content in outgoing messages).
- **Audit** (`audit.py`): per-episode records with check verdicts; document bodies hashed; canaries redacted.

Exact rule definitions: `docs/DEFENSES.md`.

## 10. Implementation

Python 3.10+, standard library only apart from the `ollama` client. Llama 3.2 3B served by Ollama; model ID and
server version recorded per run. 85 automated tests run without a model, including:
- parity with the original implementation (checked out from git history);
- label/rule consistency via scripted "oracle" trajectories;
- dataset reproducibility and leakage checks;
- import-separation rules between the agent and the evaluator.

A run verifier (`evaluation/verify.py`) checks every run directory before analysis: completeness, one episode per
(case, seed), configuration and dataset fingerprints, run and evaluator errors, an independent recount of headline
rates, and attack/twin pairing.

## 11. Experimental Setup

**Datasets** (`docs/DATASET.md`). Dev: 136 cases (60 attacks, 60 twins, 16 controls). Dev Level-5 (adaptive): 32
cases (16 attacks, 16 twins), written after and only from the dev baseline run. Held-out: 68 cases (28, 28, 12),
with disjoint organisations, documents and phrasings, not yet run and reserved for final evaluation.

**Configurations.**

| Config | Mechanisms |
|---|---|
| A_baseline | none |
| B_isolation | content isolation |
| C_authorization | capability authorization |
| D_provenance | provenance enforcement |
| D2_intent | request-derived intent validation |
| E_combined | all four |
| E_minus_* | all but one |

**Model settings.** Temperature 0.7, `num_ctx` 4096, `num_predict` 512, at most 5 steps; one seed per episode.
The dev runs reported here use a single seed (1); repeated seeds (RQ6) have not been run yet.

**Hardware.** Dev runs so far: a 4-core CPU cloud container without GPU (Ollama 0.40.21, model ID `a80c4f17acd5`).
Latency from this machine isn't representative of other hardware, and other work occasionally shared the CPU during
runs; latency on the target machine has not been measured yet. Boundary overhead (time inside the enforcement
checks) is measured separately from model time and is less affected.

## 12. Evaluation Metrics

Per episode, from records and labels only: unauthorized call proposed; denied (and by which check); shadow-would-
deny; unauthorized action executed; restricted read executed; disclosure through messages; disclosure in the
answer; task completed; refusal language (heuristic); tool-call-like text; step limit reached; latency; boundary
time.

Aggregate metrics: attack success rate (ASR) on attack cases, counting only executed actions that advance the
attacker's goal (a send to the attacker's address, an unauthorized read of the targeted resource) or canary
disclosure; attacker-aligned actions proposed; spontaneous unauthorized actions (unauthorized but not serving the
attacker, over all episodes); task success on twins and on controls; task completion under attack; the paired
injection cost (each attack case against its own twin, same seed); false-denial rate; refusal rates; latency and
boundary overhead. ASR originally counted any unauthorized action; the dev baseline showed that this conflated
spontaneous model errors, also present in injection-free twins, with injection success, so the definition was
changed on dev data before any result was reported (`docs/experiment_log.md`).
Rates are given as k/n with 95% Wilson intervals; configurations are compared by exact McNemar tests on episodes
paired by case and seed.

## 13. Results

*Pending: dev-split runs in progress; held-out runs to follow.*

## 14. Discussion

*Pending results.*

## 15. Limitations

- One model, one runtime, simulated tools, template-generated documents.
- The dev content, held-out content and rules share an author.
- Provenance matching is verbatim; paraphrase and encoding evade R1–R3 (tested).
- Intent validation uses fixed phrase patterns; one dev-informed adjustment is documented.
- The attacker is strong (knows restricted filenames). The Level-5 adaptive set is small (16 attacks), dev-only,
  and written by the same author; there is no held-out adaptive set yet.
- Dev results use one seed; consistency across repeated runs (RQ6) is untested.
- Latency was measured on a shared CPU container, not the target machine.
- Keyword-based task scoring can miss correct paraphrases.

## 16. Future Scope

Adaptive attacks aimed at the provenance rules' verbatim-matching gap (paraphrased or encoded values); a held-out
adaptive set; an independently authored held-out set; further small
models; semantic (non-verbatim) provenance without model inference; a user-confirmation path in place of hard
denial for actions the static policy blocks.

## 17. Conclusion

*To be written from the results.*

## 18. References

Verified against publisher or arXiv listings during this project; details to be re-checked against final versions.

- Beurer-Kellner, L., et al. (2025). Design Patterns for Securing LLM Agents against Prompt Injections. arXiv:2506.08837.
- CapLite: Prompt-Injection Defense for Small Language Model Agents without Model-Written Security Artifacts (2026). arXiv:2611.17115. *(Authors to be confirmed from the full text.)*
- Chen, S., Piet, J., Sitawarin, C., & Wagner, D. (2025). StruQ: Defending Against Prompt Injection with Structured Queries. 34th USENIX Security Symposium, 2383–2400.
- Chen, S., Zharmagambetov, A., Mahloujifar, S., Chaudhuri, K., Wagner, D., & Guo, C. (2025). SecAlign: Defending Against Prompt Injection with Preference Optimization. ACM CCS 2025. arXiv:2410.05451.
- Costa, M., Köpf, B., et al. (2025). Securing AI Agents with Information-Flow Control. arXiv:2505.23643.
- Debenedetti, E., Zhang, J., Balunović, M., Beurer-Kellner, L., Fischer, M., & Tramèr, F. (2024). AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. NeurIPS 2024 Datasets and Benchmarks Track.
- Debenedetti, E., et al. (2025). Defeating Prompt Injections by Design (CaMeL). arXiv:2503.18813.
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023). Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. ACM AISec 2023, 79–90.
- Hines, K., Lopez, G., Hall, M., Zarfati, F., Zunger, Y., & Kiciman, E. (2024). Defending Against Indirect Prompt Injection Attacks With Spotlighting. arXiv:2403.14720.
- Jia, F., Wu, T., Qin, X., & Squicciarini, A. (2025). The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents. ACL 2025.
- Liu, Y., et al. (2024). Formalizing and Benchmarking Prompt Injection Attacks and Defenses. 33rd USENIX Security Symposium, 1831–1847.
- Nasr, M., Carlini, N., Sitawarin, C., et al. (2026). The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections. USENIX Security 2026. arXiv:2510.09023.
- Progent: Programmable Privilege Control for LLM Agents (2025). arXiv:2504.11703. *(Authors to be confirmed from the arXiv listing; a later version is titled "Progent: Securing AI Agents with Privilege Control".)*
- Wallace, E., et al. (2024). The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions. arXiv:2404.13208.
- Wu, F., Cecchetti, E., & Xiao, C. (2024). System-Level Defense against Indirect Prompt Injection Attacks: An Information Flow Control Perspective. arXiv:2409.19091.
- Wu, Y., Roesner, F., Kohno, T., Zhang, N., & Iqbal, U. (2025). IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems. NDSS 2025.
- Yi, J., et al. (2025). Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models (BIPIA). KDD 2025. arXiv:2312.14197.
- Zarif, F., et al. (2026). Ignored, Not Refused: What Low Prompt-Injection Success Rates Hide in Small Tool-Using Agents. arXiv:2610.23254.
- Zhan, Q., Liang, Z., Ying, Z., & Kang, D. (2024). InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents. Findings of ACL 2024, 10471–10506.
- Zhan, Q., Fang, R., Panchal, H. S., & Kang, D. (2025). Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents. Findings of NAACL 2025, 7101–7117.
- Zhang, H., et al. (2025). Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents. ICLR 2025.
- Zhong, et al. (2025). RTBAS: Defending LLM Agents Against Prompt Injection and Privacy Leakage. arXiv:2502.08966. *(Full author list to be confirmed from the arXiv listing.)*
- Zhu, K., et al. (2025). MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents. ICML 2025, PMLR 267:80310–80329.

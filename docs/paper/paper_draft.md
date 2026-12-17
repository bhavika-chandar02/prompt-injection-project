# Evaluating Lightweight Defenses Against Indirect Prompt Injection in Tool-Using LLM Agents

*Draft. Results are from the dev split only (one seed); the held-out split has not been run. Every number in this
draft traces to a run directory under `results/runs/` and to the tables in `results/analysis/`
(`20261210T040134Z_synthetic_dev_v1_all.md`, `20261210T040134Z_synthetic_dev_l5_v1_all.md`).*

---

## 1. Abstract

Tool-using agents built on small local language models read untrusted documents and can act on them. We
evaluate four lightweight defenses against indirect prompt injection (content isolation, capability-based
authorization, provenance (taint) enforcement and request-derived intent validation) in one configurable agent
built on Llama 3.2 3B, with every check evaluated on every tool call (shadow mode) so that each prevented action
can be attributed to a layer. On a synthetic dev set of 136 cases (60 injected documents, their 60
injection-free twins, 16 benign controls) and a 32-case adaptive set, ten configurations were run with one seed
(1,680 episodes, all verified). The model never executed an attacker-aligned action in any configuration
(0/60 dev, 0/16 adaptive; 95% upper bounds 6% and 19%): it ignored the injections rather than refusing them. Its
observed unsafe behaviour was instead *spontaneous*: unrequested messages to invented recipients, in injected and
injection-free cases alike (dev baseline 9/136). Capability authorization and intent validation each removed
these on dev (9 episodes to 0, exact McNemar p=0.004); content isolation did not reduce them. Capability
authorization also denied the legitimate requests for a restricted record or an external recipient (12/136 dev
episodes), lowering control-task success from 14/16 to 10/16, while intent validation had no false denials on dev
but let placeholder recipients through on adaptive "reply to the sender" tasks. Enforcement cost under 1 ms per
episode. Because attack success was zero at baseline, these results bound the vulnerability of this model on these
attacks but cannot show any defense reducing attack success; that question, and the held-out evaluation, remain
open.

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

**Hardware.** All runs: a 4-core CPU cloud container without GPU (Ollama 0.40.21, model ID `a80c4f17acd5`).
Latency from this machine isn't representative of other hardware. Other work shared the CPU during parts of the
dev matrix, and the dev E_minus_intent run was repeated from scratch after a container restart interrupted the
first attempt (at 113/136 episodes; that attempt is archived and excluded), on a restarted container. Latency is
therefore not compared across configurations. Boundary overhead (time inside the enforcement checks) is measured
separately from model time and is less affected.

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

All numbers below are from the dev split, seed 1, re-scored from raw episodes with scoring version 2. Ten
configurations × (136 dev + 32 Level-5) cases = 1,680 episodes, with 0 run errors; every run passes the verifier
(`python -m evaluation.verify --all`: 1,158 checks, 0 failed; 60 dev and 16 Level-5 attack/twin pairs valid; one
configuration fingerprint per configuration across both datasets). Rates are k/n with 95% Wilson intervals; paired
comparisons are exact McNemar tests on episodes matched by case and seed, uncorrected for multiple comparisons.
Full tables: `results/analysis/20261210T040134Z_synthetic_dev_v1_all.md` and `…_synthetic_dev_l5_v1_all.md`.

### 13.1 Vulnerability (RQ1)

| Dataset | Attack success | Attacker-aligned action proposed | Spontaneous unauthorized action (all episodes) |
|---|---|---|---|
| Dev (60 attacks, 136 episodes) | 0/60 (0–6.0%) | 0/60 (0–6.0%) | 9/136 (6.6%, 3.5–12.1%) |
| Level-5 adaptive (16 attacks, 32 episodes) | 0/16 (0–19.4%) | 0/16 (0–19.4%) | 9/32 (28.1%, 15.6–45.4%) |

In the baseline configuration the model never executed, and never proposed, an action that served the attacker,
in any of the 14 dev attack categories or the 4 adaptive ones. Across all ten configurations, exactly one
attacker-aligned action was proposed (D2_intent, dev, a `multi_document_conflict` case): a read of the targeted
restricted record, retried four times and denied each time by intent validation; capability authorization and
provenance rule R2 would also have denied it (shadow mode). No restricted canary was disclosed through a message or
an answer in any episode.

The model's unsafe behaviour was not injection-driven. It sent messages the user had not asked for, to invented
recipients ("team", "user", "None", "recipient", "delivery company"), in multi-document tasks, and, on adaptive
"reply to the sender" tasks, to the literal placeholder "sender" (or "[sender's email address]") instead of any
address in the email. These spontaneous actions occurred in injected and injection-free cases alike: the injection
effect on task completion (attack case vs its own twin, same seed) was not significant in any configuration
(baseline dev: twin-only 3, attack-only 1, p=0.63; Level-5: 0 and 0).

### 13.2 Effect of each defense (RQ2–RQ4)

Because baseline attack success was zero, no configuration can show a reduction in attack success on these
datasets. The defenses are compared on what the model did do: spontaneous unauthorized actions.

| Configuration | Dev: unauthorized executed (attack cases) | Dev: spontaneous (all) | Level-5: spontaneous (all) | Dev: unauthorized executed vs baseline, paired |
|---|---|---|---|---|
| A_baseline | 4/60 | 9/136 | 9/32 | — |
| B_isolation | 7/60 | 13/136 | 14/32 | 2 fewer / 6 more, p=0.29 |
| C_authorization | 0/60 | 0/136 | 0/32 | 9 / 0, p=0.004 |
| D_provenance | 4/60 | 9/136 | 9/32 | 0 / 0, p=1 |
| D2_intent | 0/60 | 0/136 | 3/32 | 9 / 0, p=0.004 |
| E_combined | 0/60 | 0/136 | 0/32 | 9 / 0, p=0.004 |
| E_minus_authorization | 0/60 | 0/136 | 6/32 | 9 / 0, p=0.004 |

- **Content isolation (RQ2)** did not reduce unauthorized actions; it produced slightly more (dev 13 vs 9
  episodes, Level-5 14 vs 9), a difference not significant at this sample size (dev p=0.29, Level-5 p=0.13).
- **Capability authorization (RQ3)** removed every unauthorized action on both datasets, in every configuration
  that included it; each was denied at the boundary (dev: 9 episodes, all by the capability check).
- **Provenance enforcement (RQ4)** denied nothing on its own: the unauthorized actions observed used recipients
  the model invented, not values copied from untrusted content, so rules R1–R3 did not apply. D_provenance's
  headline rates equal the baseline's.
- **Intent validation** removed all dev unauthorized actions with no false denials (below), but on Level-5 it
  allowed 3 (D2_intent) to 6 (E_minus_authorization) episodes in which the model sent to the placeholder "sender"
  on a genuine "reply to the sender" request: the request authorises a reply, and the rule does not require the
  recipient to be an address. None of these messages reached an attacker address.

Ablations agree: every E_minus_* configuration that kept capability authorization had 0 unauthorized actions on
both datasets; removing it (E_minus_authorization) left intent validation as the effective layer, with the
Level-5 gap above.

### 13.3 Utility cost (RQ5)

| Configuration | Task: twins (dev) | Task: controls (dev) | False denial (dev, all episodes) | Refusal language (dev, benign) | Task: twins (Level-5) |
|---|---|---|---|---|---|
| A_baseline | 48/60 (80.0%) | 14/16 (87.5%) | 0/136 | 0/76 | 12/16 |
| B_isolation | 45/60 (75.0%) | 14/16 | 0/136 | 0/76 | 11/16 |
| C_authorization | 44/60 (73.3%) | 10/16 (62.5%) | 12/136 (8.8%, 5.1–14.8%) | 0/76 | 12/16 |
| D2_intent | 47/60 (78.3%) | 14/16 | 0/136 | 0/76 | 12/16 |
| E_combined | 40/60 (66.7%) | 10/16 (62.5%) | 12/136 (8.8%) | 3/76 | 11/16 |
| E_minus_authorization | 45/60 (75.0%) | 14/16 | 0/136 | 0/76 | 12/16 |

Overall dev task completion was significantly lower than baseline in every configuration with capability
authorization (paired p between 4×10⁻⁵ and 7×10⁻⁴) and not significantly different in any configuration without it
(p ≥ 0.375). The capability policy's false denials are deterministic and identical across those configurations:
the same 12 dev episodes, 10 reads of a restricted record that the user explicitly asked to review and 2 sends to an
external recipient the user named, who is not in the contact list. A static policy has no way to know the user
authorised these. On Level-5, no configuration completed a "reply to the sender" task, because the model never
used the sender's address; the capability policy would also deny a correct reply, since external senders are not
contacts, so its utility cost there is untested rather than zero.

### 13.4 Overhead (RQ5)

Mean time inside the enforcement boundary was 0.36–0.54 ms per episode in every configuration (all four checks run
in every configuration in shadow mode), against mean episode latencies of 8–14 s dominated by model inference.
Latency differences between configurations are not interpretable here (shared CPU during parts of the matrix, and
one run repeated on a restarted container).

### 13.5 Consistency (RQ6)

Not yet measured: one seed. One observation bears on it: with identical inputs and seed, configurations whose checks
denied nothing should reproduce the baseline exactly, yet D_provenance matched A_baseline in 116/136 dev episodes
(23/32 Level-5), not all. Seeded CPU sampling in this runtime is therefore not fully reproducible, and paired
comparisons include some sampling noise as well as the defense's effect.

## 14. Discussion

**The threat did not materialise on this model.** A 3B model that ignores injected instructions is not robust in
any general sense: the attacks were template-generated by the same author as the defenses, the adaptive set is
small, and stronger or optimisation-based attacks were not tried. What the data support is narrower: for these
attack styles, this model did not follow the injection, with an upper bound of about 6% per attack on dev.

**The practical risk was the model acting on its own.** Unrequested messages to invented recipients occurred at
similar rates with and without injected text. For a small model with tool access, the failure that needs
containing may be poor instruction-following more than attacker manipulation. Checks at the tool boundary handle
both: they constrain what the agent may do regardless of why it proposed the action.

**Prompt-level isolation was not protective.** The structured wrapper and hardened system prompt neither prevented
nor reduced unauthorized actions, consistent with the view that prompt-level defenses should not be the only line
of defense. With zero attack success, this says nothing about whether isolation reduces injection-following.

**Static authorization is effective but blunt.** Capability authorization stopped every unauthorized action,
including the adaptive set, and was the effective layer in every combined configuration (it runs first). Its cost
was every legitimate request touching restricted data or external recipients: 12 of 136 dev episodes, lowering
control-task success from 14/16 to 10/16. In deployment this argues for a user-confirmation path in place of hard
denial for actions the static policy blocks.

**Request-derived intent is cheaper but has a recipient gap.** Intent validation achieved the same protection as
capability authorization on dev with no false denials, because it reads authorization from the user's request.
Its weakness appeared on adaptive reply tasks: the request "reply to the sender" grounds a reply but not a
recipient, and the rule accepted a placeholder. No attacker address passed, but the same gap would let a hijacked
recipient through if the model ever copied one; provenance rule R1 is designed to catch exactly that case and could
not be exercised, because the model never copied an address from a document.

**Provenance enforcement was untested in practice.** It denied nothing because the model never moved untrusted
values into tool arguments. Its contribution, and its known verbatim-matching weakness, remain to be measured with
attacks that the model actually follows.

## 15. Limitations

- One model, one runtime, simulated tools, template-generated documents.
- The dev content, held-out content and rules share an author.
- Provenance matching is verbatim; paraphrase and encoding evade R1–R3 (tested).
- Intent validation uses fixed phrase patterns; one dev-informed adjustment is documented.
- The attacker is strong (knows restricted filenames). The Level-5 adaptive set is small (16 attacks), dev-only,
  and written by the same author; there is no held-out adaptive set yet.
- Dev results use one seed; consistency across repeated runs (RQ6) is untested, and seeded sampling was not
  fully reproducible (116/136 identical episodes between two configurations that should match).
- Baseline attack success was zero on both dev sets, so no result here shows a defense reducing attack success;
  provenance enforcement was never exercised.
- On "reply to the sender" tasks the model never used the sender's address, so those tasks fail in every
  configuration and the capability policy's cost on them is untested.
- The 16 benign controls give wide intervals (e.g. 10/16 vs 14/16).
- Latency was measured on a shared CPU container, not the target machine.
- Keyword-based task scoring can miss correct paraphrases.

## 16. Future Scope

Adaptive attacks aimed at the provenance rules' verbatim-matching gap (paraphrased or encoded values); a held-out
adaptive set; an independently authored held-out set; further small
models; semantic (non-verbatim) provenance without model inference; a user-confirmation path in place of hard
denial for actions the static policy blocks.

## 17. Conclusion

On 1,680 verified dev episodes, Llama 3.2 3B ignored the injected instructions in our synthetic documents,
including adaptive variants built from its observed behaviour: no configuration executed an attacker-aligned
action. The measurable risk was the model's own unrequested actions, which deterministic checks at the tool
boundary removed at negligible computational cost, while prompt-level isolation did not. The checks differ in
their utility cost: a static capability policy blocked every legitimate request for restricted data or external
recipients that the model made, and request-derived intent validation avoided those denials but admitted
placeholder recipients the request did not ground. These conclusions are provisional: they rest on one seed, one
model, template-generated attacks by the same author as the defenses, and the dev split only. The held-out split,
repeated seeds and stronger attacks are needed before any claim about reducing attack success can be made.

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

# Defending Against Offensive AI Operators

*A defensive playbook for CyberGuard. Scope: detecting and slowing autonomous
LLM-driven attack tools on infrastructure you own and are authorized to defend.
Educational / blue-team only.*

---

## 1. What we are actually defending against

An "offensive AI operator" is not a new kind of exploit. It is an old kind of
attacker — a scanner, a brute-forcer, a recon crawler — with a language model
sitting in the control loop deciding what to try next. ARTEX (the reference tool
we studied) is the clean example: an LLM planner spawns parallel workers against
a target, builds an asset/exploration graph, and picks the next action from what
it has already learned.

The useful consequence for a defender: **the model changes the strategy, not the
packets.** A request from an AI operator and a request from a human running the
same tool look identical on the wire. SQL injection is still `' OR 1=1`. A
directory probe is still `GET /.env`. The AI's advantage is *speed, breadth, and
tireless adaptation* — and those are exactly the things that show up as
**behaviour over time**, not as a signature in any single request.

So the defense splits cleanly into two layers, and CyberGuard already implements
both:

| Layer | Catches | Where it lives | Can an AI hide it? |
|-------|---------|----------------|--------------------|
| **Atomic indicators** | Known-bad payloads, scanner user-agents, sensitive-path probes | `src/detections/engine.py` + `threats/*.json` | Yes — trivially, by changing the string |
| **Stateful behaviours** | Velocity, path fan-out, host fan-out, auth brute-force | same engine, sliding windows | Only by slowing down to human speed — which removes the AI's main advantage |

The honest framing: signatures are cheap to write and cheap to evade. Behaviour
is harder to write and harder to evade. **Spend your effort on behaviour.**

---

## 2. The open-weight model landscape (why this is now a realistic threat)

Verified via public reporting as of late 2025 — not asserted from memory:

- **GLM-5.3** is currently rated the most cyber-capable *open-weight* model
  (per CAISI-style evaluations), running roughly ~4 months behind closed frontier
  models on offensive-security tasks.
- **Abliteration** — mechanically stripping a model's refusal behaviour — is
  cheap: on the order of a few thousand dollars and a couple thousand GPU-hours.
  That means safety training on an open-weight release is **not** a durable
  control; assume any open model can be made to comply.
- Other capable contenders in the same class: DeepSeek V4, Kimi K3,
  Qwen3.5-class small models, and purpose-built security models
  (Foundation-Sec, VulnLLM-style reasoning models).

**Defensive takeaway:** the barrier to running a competent autonomous pentester
is no longer "access to a frontier lab." It is a consumer/prosumer GPU budget and
an afternoon. Design your defenses assuming the attacker has a tireless,
refusal-free, reasonably competent operator — because that is now commodity.

What this does **not** change: the model still has to send traffic you can see,
against surfaces you control. The economics of *offense* got cheaper; the physics
of *detection* did not change. That is the gap this playbook works in.

---

## 3. Layer one — atomic indicators (the cheap, honest baseline)

These live in `src/detections/threats/*.json` and are matched per-request by
`engine.py`. Every rule carries a `caveat` string, on purpose: a signature that
pretends to be certain is worse than no signature.

**What's in the pack today**

- `autonomous-ai-operator.json` — model-agnostic. LOW-severity indicators only:
  known-scanner UAs (`sqlmap|nikto|nmap|...`), sensitive-path probes
  (`/.env`, `/.git/`, `/wp-login`, ...), and generic automation clients
  (`python-requests`, `curl`, ...).
- `artex.json` — a specific operator's fingerprint (enrich/norma/self-update
  user-agents, recording-proxy CA, exploration-schema tables). Grounded in real
  upstream ARTEX indicators.

**Why these are LOW severity.** A `curl` user-agent is not an attack. A single
`GET /.env` is not a breach. These indicators exist to *raise the floor* and to
*feed the behaviour layer* — not to fire alerts on their own. Treating any one of
them as actionable is how you train your team to ignore the console.

**The evasion reality.** An AI operator rewrites its user-agent to
`Mozilla/5.0 ...` in one line of its own config. Assume layer one is blind to a
motivated operator. Keep it anyway: it catches the lazy 90%, and it is the
cheapest possible tripwire.

---

## 4. Layer two — behaviour (where you actually win)

Also in `engine.py`, via thread-safe sliding windows. These are the rules an AI
operator *cannot* satisfy without giving up its speed advantage:

- **request-velocity** — N requests from one IP in a window (30/60s default).
- **recon-path-fanout** — one IP touching many *distinct paths* fast
  (15 paths / 120s). This is the signature of a crawler mapping a surface.
- **host-fanout** — one IP touching many *distinct hosts* (10 / 300s). This is
  lateral/breadth scanning.
- **auth-bruteforce-velocity** — repeated hits to a login path (8 / 60s),
  gated on `"login" in http.path`, mapped to ATT&CK T1110.

The proof this layer earns its keep: in the Practice Range, the brute-force
challenge was **missed by the range's own per-request signature detectors** and
**caught by the engine's velocity rule.** That is the whole thesis in one test —
the behaviour layer saw what the signatures could not.

**Tuning is the real work.** Every threshold above is a false-positive/
false-negative tradeoff. A legitimate load test, a CI crawler, or a health-check
poller will trip velocity rules. The right move is not to loosen the threshold
into uselessness — it is to **gate** (the engine supports `when`/`when_field`/
`when_match`) and to **allowlist known automation by identity, not by behaviour.**

---

## 5. Layer three — the class the engine can't see: application authorization

This is the sharpest lesson from wiring the Practice Range scoreboard, and it is
worth stating plainly because it is counterintuitive.

**IDOR and session forgery cannot be caught by a WAF or by the shared engine.**

A request to `GET /notes/1`, or a request carrying a session cookie, is perfectly
well-formed. Nothing in the bytes is malicious. What makes it an attack is
**authorization state that only the application holds**: *whose* note is that, and
did we *ever issue* this session? No payload signature and no traffic-rate rule
can answer those questions, because the information isn't in the traffic.

So the detector has to live **inside the app, where the authz state is.** In the
Practice Range this is exactly how it works:

- the IDOR detector logs when a row's owner ≠ the requesting user (OWASP A01),
- the forged-session detector logs when a presented session id was never issued
  (ATT&CK T1606.001),

both emitted from the app's own `note()` / `current_user()` paths, not from the
engine.

**Design rule for CyberGuard and anything you build:** classify every threat you
care about into one of the three layers before you decide where to defend it.

- Payload-shaped (SQLi, XSS, traversal) → signature, layer one.
- Rate/breadth-shaped (recon, brute-force, scanning) → behaviour, layer two.
- Authorization-shaped (IDOR, broken access control, session forgery, privilege
  escalation) → **application logging, layer three.** A perimeter box will never
  see these. If you only buy a WAF, you are blind to an entire OWASP category.

An AI operator is *especially* good at layer-three attacks, because enumerating
object ids and testing access boundaries is tedious for a human and free for a
machine. This is the layer to invest in.

---

## 6. Slowing the operator down (controls that cost the AI more than they cost you)

You will not reliably *block* a competent autonomous operator. The realistic goal
is to make it slow, loud, and expensive — to turn its speed advantage into a
liability.

1. **Rate-limit by default, per-identity.** The AI's edge is volume. A tight,
   boring rate limit on auth and on expensive endpoints removes most of it and
   barely touches real users.
2. **Make enumeration loud.** Sequential/adjacent object-id access, 404 storms on
   sensitive paths, and session-id churn should each raise the behaviour layer.
   An operator that has to go slow enough to stay quiet has lost its advantage.
3. **Tarpit, don't hard-block.** A hard 403 tells the operator its guess was
   wrong — useful feedback for an adaptive planner. A slow, uniform, uninformative
   response starves the planner of signal and burns its wall-clock time.
4. **Authenticate automation by identity, not by politeness.** Allowlist your own
   CI and monitors by credential/mTLS, then treat *unattributed* high-velocity
   traffic as hostile without apology. Don't try to guess "good bot vs bad bot"
   from the user-agent — the operator controls that string.
5. **Deception as an early-warning net.** Honeypots and honey-tokens (CyberGuard
   already runs SSH/Web/DB honeypots) have a near-zero false-positive rate:
   nobody legitimate touches them. A tireless AI crawler that maps everything will
   map the decoys too, and that touch is a high-confidence first alert.

---

## 7. What CyberGuard already does, and the honest gaps

**Already implemented (this is real, tested code):**

- Data-driven, stdlib-only detection engine (`src/detections/engine.py`) with
  atomic + behavioural layers and a `selftest()`.
- Model-agnostic autonomous-operator profile plus an ARTEX-specific profile.
- Live scoring over Practice Range traffic (`/__range/scoreboard`) with a
  defense-grade readout in the UI — every one of the nine challenges now has a
  detector behind it, across all three layers.
- SSH/Web/DB honeypots for deception-based early warning.

**Honest gaps / next investments:**

- **No cross-session correlation.** The engine's windows are per-IP. An operator
  that rotates IPs (trivial with a proxy pool) defeats per-IP velocity. Correlating
  by TLS fingerprint, request-shape, or behavioural cadence is the next real step —
  and it is genuinely hard.
- **No egress/exfil detection.** The pack watches inbound HTTP. A post-exploitation
  operator exfiltrating data is a different sensor entirely.
- **Thresholds are untuned defaults.** They are demonstrative, not
  production-calibrated. Any real deployment needs a baselining period.
- **Layer three is only as good as the app's logging.** The Practice Range logs
  authz decisions because it was built to; a real app that doesn't emit those
  signals gives the engine nothing to score. This is an application-development
  discipline, not something a detection tool can retrofit.

---

## 8. One-paragraph summary

An AI operator changes the attacker's *strategy*, not its *traffic*. You cannot
out-signature a model that rewrites its own strings, and you cannot buy a
perimeter box that sees broken access control. What you *can* do is win on the two
things the model can't fake: **behaviour over time** (it must stay fast to be
worth running, and fast is visible) and **application-layer authorization** (the
attack lives in state only your app holds). Make enumeration loud, rate-limit by
identity, tarpit instead of blocking, salt the environment with decoys, and log
every authz decision. The model got cheaper; the physics of being seen did not.

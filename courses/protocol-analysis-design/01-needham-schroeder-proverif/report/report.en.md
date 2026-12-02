# Experiment 1: Formal Analysis of the Needham-Schroeder Public-Key Protocol in ProVerif

> [简体中文](report.md) | **English**
>
> Models, verification script and re-run data live in this directory; see [README.en.md](../README.en.md) for the short overview.

## 1. Goals and scope

This experiment analyses the Needham-Schroeder public-key (NS-PK) protocol with ProVerif:

1. install ProVerif and run a basic smoke test;
2. audit the course-provided `NS.pv` and reproduce the classic man-in-the-middle (Lowe) attack;
3. analyse five variants that differ in how keys are distributed, registered and certified;
4. re-check the five "fixed" models and verify that the fixes really hold;
5. correct the models whose fixes turned out to be unsound and re-verify them.

## 2. Background

### 2.1 Dolev-Yao model and ProVerif

ProVerif works in the symbolic Dolev-Yao model: primitives are abstracted into functions and rewrite rules
(`fun` / `reduc`), the attacker controls the public channel `c` and may intercept, forward, replay and
construct any public term, but cannot decrypt without the key. Protocols are written in a process calculus;
ProVerif translates processes and attacker capabilities into Horn clauses and decides reachability of queries.

The primitives used here:

```proverif
fun aenc(bitstring, pkey): bitstring.
reduc forall x: bitstring, y: skey; adec(aenc(x, pk(y)),y) = x.

fun sign(bitstring, sskey): bitstring.
reduc forall x: bitstring, y: sskey; checksign(sign(x,y), spk(y)) = x.

fun senc(bitstring, bitstring): bitstring.
reduc forall x: bitstring, y: bitstring; sdec(senc(x,y),y) = x.
```

### 2.2 Events and injective correspondence

Authentication is expressed with events: parties emit `event` at key points, and queries check the
correspondence between them.

- `query x: t; event(end(x)) ==> event(begin(x)).` — whenever `end` happens, some `begin` happened before;
- the `inj-` prefix makes the correspondence **injective**: each `end` needs a *distinct* `begin`, ruling out replay;
- secrecy is written `query attacker(secret)`, and `not attacker(secret[]) is true` means the attacker never learns it.

### 2.3 Vacuous truth

Correspondence queries have a trap: if the `end` event is unreachable, `end ==> begin` is trivially true,
which says nothing about security. Likewise, if a secret is never sent by any process, `attacker(secret)`
is trivially false.

This re-check therefore adds reachability queries to every fixed model:

```proverif
query i: identity, r: identity, s: bitstring; event(endA(i, r, s)).
```

Only `RESULT not event(endA(i,r,s)) is false` proves the event can actually happen.
This step is the main difference from the original report (see section 7).

## 3. Environment

- OS: Windows 11
- Tool: ProVerif 2.05 (official Windows binary package)
- Scripting: PowerShell 5.1
- Plotting: Python 3.12 + matplotlib (see [`requirements.txt`](../../../../requirements.txt) at the repository root)

## 4. Models and layout

### 4.1 Protocol

The three messages of NS-PK are:

```
1. A → B : {Na, A}_{pkB}
2. B → A : {Na, Nb}_{pkA}
3. A → B : {Nb}_{pkB}
```

Both parties are assumed to know each other's public key in advance. That assumption is exactly the flaw:
in message 1 the initiator simply takes whatever key it receives off the channel and never checks that it
belongs to the intended responder.

### 4.2 Files

| Path | Content |
|---|---|
| [`src/NS.pv`](../src/NS.pv) | Original course model with comments, 6 queries |
| [`src/NeedhamSchroederPK-var1.pv`](../src/NeedhamSchroederPK-var1.pv) | Compact model isomorphic to `NS.pv` |
| [`src/NeedhamSchroederPK-var2.pv`](../src/NeedhamSchroederPK-var2.pv) | Adds a key server `processS` and dynamic registration `processK` |
| [`src/NeedhamSchroederPK-var3.pv`](../src/NeedhamSchroederPK-var3.pv) | Full `beginBfull/endBfull` events and richer interaction |
| [`src/NeedhamSchroederPK-var4.pv`](../src/NeedhamSchroederPK-var4.pv) | Registration restricted to non-A/B hosts, `choosekey` selects the private key |
| [`src/NeedhamSchroederPK-var5.pv`](../src/NeedhamSchroederPK-var5.pv) | No server, raw public-key exchange, extra `secret NaA/NbA/NaB/NbB` queries |
| [`src/fixed/`](../src/fixed) | Fixed models; events and queries use cross-party semantics |
| [`verify.ps1`](../verify.ps1) | Re-runs all 11 models and checks expectations |
| [`data/verify_results.csv`](../data/verify_results.csv) | Re-run summary |

### 4.3 How the variants differ

- **var1** exposes the same weakness as `NS.pv`; it confirms the compact model does not change the verdict.
- **var2** adds a key server. The initiator asks it for a signed (host → key) certificate, but the
  registration process allows any host name to be bound to any public key.
- **var3** makes the interaction more elaborate and carries full parameters in the events.
- **var4** restricts registration to hosts other than A and B, but the attacker can still register `a_3` with its own key.
- **var5** drops the server and returns to raw key exchange, i.e. the same attack surface as var1.

## 5. Method

All models are re-run with the same ProVerif 2.05 build:

```powershell
proverif src\NS.pv
proverif src\fixed\NSfix.pv
```

Batch mode:

```powershell
.\verify.ps1
```

`verify.ps1` does two things:

1. **Attacks still reproduce** — for the six vulnerable models it counts the violated properties and
   compares with the expectation (3 for `NS`/`var1`/`var2`/`var5`, 4 for `var3`/`var4`);
2. **Fixes are not vacuous** — for the five fixed models it requires zero violated properties *and*
   at least two reachability queries printing `not event(...) is false`.

The results are written to [`data/verify_results.csv`](../data/verify_results.csv) and plotted by
[`data/plot_summary.py`](../data/plot_summary.py).

## 6. Results

### 6.1 `NS.pv`: the man-in-the-middle attack

Counterexample produced by ProVerif:

1. A receives the attacker's key `pk(a)` (impersonating B) and sends `aenc((Na, pkA), pk(a))`, firing `beginBparam(pk(a))`;
2. the attacker decrypts with `sk(a)`, re-encrypts `(Na, pkA)` under `pkB` and forwards it;
3. B decrypts, fires `beginAparam(pkA)`, and replies `aenc((Na, Nb), pkA)`;
4. the attacker forwards that message to A unchanged;
5. A decrypts, replies `aenc(Nb, pk(a))`;
6. the attacker decrypts `Nb`, encrypts it under `pkB` and sends it to B;
7. B checks `Nb`, fires `endBparam(pkB)`, and sends `senc(secretBNa, Na)` and `senc(secretBNb, Nb)`;
8. the attacker decrypts both secrets with the nonces it already knows.

Query output:

```
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

In other words: **responder authentication fails and both responder nonces leak; the initiator's secrets stay secret.**

Two caveats:

- in this trace A never fires `endAparam` — it stops as soon as the received key is not `pkB` — so
  "initiator authentication holds" only means the correspondence is valid for honest runs, not that A can
  complete the session under attack;
- `endAparam` records `pk(skA)` (A's own key) while `beginAparam` records `pkY` (the peer key B learned
  from the message). The two parameters are not symmetric; this is the convention of the course model,
  and conclusions must be read with that in mind (see 7.6).

### 6.2 The five variants

| Model | Violated queries | Attack shape |
|---|---|---|
| `var1` | same as `NS.pv` (3) | Same MITM |
| `var2` | `endBparam` + B's two secrets (3) | Attacker registers `a_3` with **its own** key; A's handshake with `a_3` is relayed to B |
| `var3` | `endBparam`, `endBfull` + B's two secrets (4) | Full events do not correspond; registration is still exploitable |
| `var4` | same as `var3` (4) | Registration only excludes A/B, so `a_3` can still be registered; a reflection trace with A talking to itself appears |
| `var5` | `endBparam` + `NaB`, `NbB` (3) | Without a server the protocol degrades to the var1 MITM |

The original report described the var2 attack as "binding **Bob's key** to a malicious host name".
The actual counterexample registers the attacker's own key: the trace contains `get keys(a_3, pk(a_9))`,
and the attacker then relays. Both stories are "malicious registration + relay", but the details differ;
this report follows the counterexample.

### 6.3 Fixed models

All five fixed models satisfy every property query, and the `end` events are reachable (2/2 each):

| Model | Authentication | Secrecy | Events reachable |
|---|:---:|:---:|:---:|
| `NSfix` | ✓ | ✓ | 2/2 |
| `var2fix` | ✓ | ✓ | 2/2 |
| `var3fix` | ✓ | ✓ | 2/2 |
| `var4fix` | ✓ | ✓ | 2/2 |
| `var5fix` | ✓ | ✓ | 2/2 |

## 7. Re-check and corrections

The original report concluded that "all five variants were analysed, fixed, and finally met the security
requirements". Re-running them shows that three of the five fixes were unsound and one used tautological queries.

### 7.1 `NSfix.pv`: certificate checking never worked

The original model declared:

```proverif
free ca: spkey.              (* CA public key *)
free sskCA: sskey [private].  (* CA private key *)
fun cert(identity, pkey): bitstring.
...
let (idX: identity, pkX: pkey) = checksign(certX, ca) in
```

Two problems:

1. `ca` and `spk(sskCA)` are unrelated free names, so `checksign(sign(m, sskCA), ca)` never reduces;
2. certificates are built with the `cert(id, pk)` constructor but matched as a pair `(id, pk)`, which
   cannot succeed even if the signature verifies.

Consequently `beginBparam`, `endAparam`, `beginAparam` and `endBparam` were **all unreachable**, and the
six property queries were vacuously true. Reachability queries make it obvious:

```
RESULT not event(beginAparam(x,y)) is true.   ← unreachable
RESULT not event(endAparam(x,y)) is true.
RESULT not event(beginBparam(x,y)) is true.
RESULT not event(endBparam(x,y)) is true.
```

Fix:

- generate and publish the CA key in `process` with `new skCA: sskey; let pkCA = spk(skCA)`;
- sign certificates as pairs `sign((idA, pkA), skCA)` and verify with `let (=idB, pkB) = checksign(certB, pkCA)`;
- use initiator-view `(initiator, responder, session)` and responder-view `(responder, initiator, session)`
  events, and cross-party queries `endA(i,r,s) ==> beginB(r,i,s)` and `endB(r,i,s) ==> beginA(i,r,s)`.

After the fix `NSfix.pv` proves authentication in both directions, keeps all four secrets, and all four
events are reachable.

### 7.2 `var3fix.pv`: different session ids on the two sides

The responder generated its own session id:

```proverif
let processResponder(...) =
    new sessionId: nonce;      (* responder's own session id *)
    ...
    event beginA(xB, initHost, sessionId);
```

while the initiator used a different one. The two are essentially never equal, so the cross-party query
`endB(i,r,s) ==> beginA(r,i,s)` must fail. The original query compared `endB` and `beginB` inside the same
process, which hid the problem.

Fix: the responder now reuses the initiator's session id (`let sessionId = recvSessionId in`); nothing else changed.
The cross-party queries hold after the fix.

### 7.3 `var5fix.pv`: the session key was never transmitted

The original model encrypted secrets with a fresh key:

```proverif
new sessionKey: bitstring;
out(c, senc(secretA, sessionKey))
```

`sessionKey` is neither sent to the peer nor derived from a shared nonce, so the attacker could never
decrypt it: `not attacker(secretA)` was true **vacuously**.

Fix: use the shared nonce `Nb` as the session key. Secrecy still holds, but now it is meaningful.

### 7.4 `var2fix.pv`: tautological authentication queries

The model fired `beginB(...)` at the start and `endB(...)` at the end of the *same* initiator process, and
queried `endB(i,r,s) ==> beginB(i,r,s)`. The query compares two events of one process and is true whenever
the process finishes; it says nothing about the responder taking part.

Fix: switch to cross-party queries `endB(i,r,s) ==> beginA(r,i,s)` and `endA(r,i,s) ==> beginB(i,r,s)`.
They still hold, so the repair itself is valid — the original queries simply did not test the right thing.

### 7.5 `var4fix.pv`: passes

`var4fix` already used cross-party parameters and queries (the initiator fires `beginBparam/endAparam`, the
responder fires `beginAparam/endBparam`). Only reachability checks were added, and it passes.

### 7.6 Differences from the original report

| Conclusion | Original report | This re-check |
|---|---|---|
| `NSfix` is sound | sound | **No**: certificate checking was broken, verdicts were vacuous; rewritten |
| `var2fix` is sound | sound | Sound, but the original queries were tautological; now cross-party |
| `var3fix` is sound | sound | **No**: session ids differed on the two sides; repaired |
| `var4fix` is sound | sound | Sound |
| `var5fix` is sound | sound | **Secrecy was vacuous**; repaired |
| "A's authentication is safe" | safe | A matter of convention: `endAparam` records A's own key (`var2` hard-codes `A`), so it does not mean "A authenticates B" |
| `var2` attack detail | binds Bob's key | The counterexample binds the attacker's own key and then relays |

## 8. Conclusions

1. The NS-PK man-in-the-middle attack reproduces reliably: responder authentication and nonce secrecy both
   break, because the initiator never binds the public key to an identity.
2. All five variants leave a gap in either "identity–key binding" or registration: as soon as the attacker
   can associate an arbitrary host name with an arbitrary key, the MITM comes back in a different shape.
3. A fixed model cannot be accepted just because its queries return true. It is necessary to check that
   - the authenticated events are reachable (no vacuity);
   - the authentication queries are cross-party (no tautology);
   - the key guarding the secrets is actually shared by both parties.
4. This re-check corrected `NSfix`, `var3fix` and `var5fix`, and unified all queries to cross-party
   semantics. All 11 models now reproduce their expected results with `verify.ps1`.

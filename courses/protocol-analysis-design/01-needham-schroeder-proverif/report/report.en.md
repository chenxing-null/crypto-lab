# Experiment 1: Formal Analysis and Design of the Needham-Schroeder Public-Key Protocol

> [简体中文](report.md) | **English**
>
> This report records a complete analysis: the threat model and the goals, the ProVerif model, the attack
> found by the tool, and what it actually takes to fix it.
> All screenshots come from actual runs; terminal captures from the experiment are in the appendix.

## Environment

- OS: Windows 11
- Tool: ProVerif 2.05 (official Windows binary package; `proverif --help` prints the version)
- Scripting: PowerShell 5.1; all models are re-run through [`verify.ps1`](../verify.ps1)
- Figures: Python 3.12 + matplotlib (dependencies in [`requirements.txt`](../../../../requirements.txt) at the repository root)

## 1. Goals

1. Install ProVerif and learn its basic workflow;
2. formally analyse the Needham-Schroeder public-key (NS-PK) protocol with ProVerif;
3. understand how authentication and secrecy are defined in the symbolic model and how an attack breaks them;
4. analyse five variants and see why binding identity to public key is the core design problem;
5. verify the fixed models and recognise "fixes" whose queries pass without proving anything.

## 2. Threat model and analysis goals

### 2.1 The Dolev-Yao attacker

Formal analysis does not assume a passive eavesdropper. In the Dolev-Yao model the attacker controls the
public channel `c`:

- it may intercept, delete, modify and replay any message;
- it may encrypt, decrypt and sign with keys it knows;
- it may build arbitrary public terms (nonces, key pairs, pairs, projections);
- the only thing it cannot do is decrypt without the key or forge a signature.

Correctness therefore becomes a **symbolic reachability problem**: starting from its initial knowledge,
can the attacker derive a secret, or make an event happen that should not?

### 2.2 Formal definitions of authentication and secrecy

Authentication is not a slogan but a **correspondence** between events:

```proverif
(* whenever responder B finishes, initiator A must have started *)
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).
```

- `event(...)` marks key points in the protocol;
- `==>` says the right-hand event must happen before the left-hand one;
- `inj-` makes it **injective**: every `end` needs a *distinct* `begin`, which rules out replay-based fake authentication.

Secrecy is `query attacker(secret)`: `not attacker(secret[]) is true` means the attacker can never derive it.

Both kinds of query share a precondition: **the queried event must be reachable**. If `end` can never happen,
`end ==> begin` holds vacuously; if the secret is never sent, `attacker(secret)` is vacuously false.
This is exactly the root of the three false "successful fixes" seen later.

## 3. What NS-PK was designed to do

### 3.1 Message flow

![NS public-key protocol](../docs/images/protocol-flow.png)

```text
1. A → B : {Na, A}pkB
2. B → A : {Na, Nb}pkA
3. A → B : {Nb}pkB
```

### 3.2 The role of each message

- **Message 1**: A generates a nonce `Na` and sends it with its identity, encrypted under B's key.
  `Na` lets B check freshness and blocks replay;
- **Message 2**: B echoes `Na` together with a fresh `Nb`, encrypted under A's key.
  Seeing `Na` convinces A that the peer really received its message;
- **Message 3**: A echoes `Nb`; after checking it, both sides use `Nb` as the session key.

The design assumes that **both parties already know each other's public key**. That assumption is the flaw:
in a real network A can only obtain "B's key" from the channel or a directory, and the protocol itself has
no mechanism to check that the key really belongs to B.

## 4. Modelling it in ProVerif

### 4.1 Abstracting the primitives

ProVerif does not implement cryptography; it keeps only the algebraic properties:

```proverif
fun aenc(bitstring, pkey): bitstring.
reduc forall x: bitstring, y: skey; adec(aenc(x, pk(y)),y) = x.

fun sign(bitstring, sskey): bitstring.
reduc forall x: bitstring, y: sskey; checksign(sign(x,y), spk(y)) = x.

fun senc(bitstring, bitstring): bitstring.
reduc forall x: bitstring, y: bitstring; sdec(senc(x,y),y) = x.
```

A `reduc` states an equation such as "decrypting an encryption returns the plaintext", and the tool derives
what the attacker can compute. This ignores block modes, padding and implementation bugs, but it is precise
enough for protocol-logic flaws.

### 4.2 Processes and event instrumentation

The course model writes both parties as repeatable processes and places events at key points:

```proverif
let processA(pkB: pkey, skA: skey) =
  in(c, pkX: pkey);                 (* "B's public key" taken from the channel *)
  event beginBparam(pkX);
  new Na: bitstring;
  out(c, aenc((Na, pk(skA)), pkX));
  in(c, m: bitstring);
  let (=Na, NX) = adec(m, skA) in
  out(c, aenc(NX, pkX));
  if pkX = pkB then
    event endAparam(pk(skA));       (* A "finishes" only if pkX = pkB *)
  ...

let processB(pkA: pkey, skB: skey) =
  in(c, m: bitstring);
  let (NY, pkY) = adec(m, skB) in
  event beginAparam(pkY);
  new Nb: bitstring;
  out(c, aenc((NY, Nb), pkY));
  in(c, m3: bitstring);
  if Nb = adec(m3, skB) then
    if pkY = pkA then
      event endBparam(pk(skB));
  ...
```

Two details shape how the results must be read:

1. A performs no check when it receives `pkX`; `event beginBparam(pkX)` records "A believes the peer owns this key";
2. `endAparam` carries **A's own key** `pk(skA)`, while `beginAparam` carries **the peer key** `pkY` that B received.
   The two parameters are not symmetric, so this query being true only means the events can correspond in
   honest runs — it cannot be read as "A authenticates B".

### 4.3 Queries

```proverif
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).
query x: pkey; inj-event(endAparam(x)) ==> inj-event(beginAparam(x)).
query attacker(secretANa); attacker(secretANb);
      attacker(secretBNa); attacker(secretBNb).
```

Once the model is written, everything reduces to the answers of these six queries.

### 4.4 Three modelling traps

- **Vacuity**: an unreachable `end` makes the correspondence trivially true;
- **Same-process comparison**: placing `begin` and `end` in one process makes the query always true
  without checking the peer;
- **Inconsistent parameter semantics**: the two sides record different things, so the verdict cannot be interpreted.

These three traps reappear in sections 6 and 8.

## 5. Finding and reading the attack

### 5.1 Running the tool

![ProVerif version](../docs/images/runs/run-01-version.png)

`proverif src/NS.pv` finds an attack trace immediately:

![NS.pv attack trace](../docs/images/runs/run-02-ns-trace.png)

### 5.2 Reading the trace line by line

![Man-in-the-middle attack](../docs/images/mitm-attack.png)

1. `in(c, pk(a))`: the "B's key" A receives is actually the attacker's `pk(a)`;
2. A sends `aenc((Na,pkA), pk(a))` and fires `beginBparam(pk(a))`;
3. the attacker decrypts `(Na, pkA)` with `sk(a)` and forwards it encrypted under the real `pkB`;
4. B decrypts, fires `beginAparam(pkA)`, and replies `aenc((Na,Nb), pkA)`;
5. the attacker forwards this message unchanged; A decrypts and replies `aenc(Nb, pk(a))`;
6. the attacker decrypts `Nb`, encrypts it under `pkB` and sends it to B;
7. B accepts, fires `endBparam(pkB)`, and sends its two secrets;
8. the attacker decrypts `secretBNa` and `secretBNb` with the nonces it already knows.

The point is that **B believes it is talking to A the whole time**, while A really is talking to "the owner of
the key it received" — which simply is not B. Nothing in the protocol lets A notice.

### 5.3 Reading the query results

![NS.pv verification summary](../docs/images/runs/run-03-ns-summary.png)

```text
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

- **Responder authentication fails**: B's final `beginBparam` does not correspond — B believes the peer is the
  owner of `pk(a)`, while A believes the peer is B;
- **Both responder nonces leak**: `Na` and `Nb` both appear in messages the attacker can decrypt;
- **A's secrets stay secret**: A stops as soon as `pkX = pkB` fails, so it never reaches the two `out` statements.
  That is also why the `endAparam` query is `true`: A never fires it in this trace.
  So "initiator authentication holds" does not mean "the attack does not affect A"; it only says the
  correspondence is valid for honest runs.

This is the classical NS conclusion: **authentication breaks in one direction, but the secrecy loss is real**.

## 6. Designing the fix

### 6.1 Principle: bind identity to key

The root cause is not weak encryption but the fact that A cannot tell whose key it holds. The fix must provide
an **authenticated binding between identity and public key**. The course model uses a certificate authority:

```proverif
(* the CA signs (identity, public key) certificates *)
out(c, sign((idA, pkA), skCA));
out(c, sign((idB, pkB), skCA));

(* A accepts only a certificate that belongs to B *)
in(c, certB: bitstring);
let (=idB, pkB: pkey) = checksign(certB, pkCA) in
```

Two details decide whether the fix works:

1. `pkCA` must really be `spk(skCA)`, otherwise `checksign` never reduces;
2. certificates must be built as **pairs** `(id, pk)` and matched as pairs.

### 6.2 Verifying the fix

![NSfix verification](../docs/images/runs/run-04-nsfix.png)

Both authentication directions and all four secrets hold; the reachability queries (`not event(...) is false`)
confirm the `end` events really happen, so this is not vacuity.

### 6.3 Why "all queries true" does not mean "fixed"

Compare three counterexamples:

| Symptom | What it looks like | How to detect |
|---|---|---|
| certificate check never reduces | all `end` events unreachable, everything "true" | add `query event(endX(...))` and check reachability |
| session ids differ on the two sides | cross-party queries fail, same-process queries still true | move `end`/`begin` to different parties and compare parameters |
| session key never transmitted | nobody can decrypt, secrecy is vacuous | ask "how does the peer obtain this key?" |

In all three cases the tool prints "true", yet nothing has been verified.
Designing the queries is half of formal analysis: with the wrong query, the tool only gives you a nice illusion.

## 7. The five variants: playing with key distribution

### 7.1 Variants and differences

| Variant | Mechanism | Problem it targets | Result |
|---|---|---|---|
| `var1` | compact model isomorphic to `NS.pv` | control | identical attack |
| `var2` | key server `processS` + dynamic registration `processK` | replace raw keys by signed (host → key) certificates | still broken by a MITM |
| `var3` | richer interaction, full events (`endBfull`, ...) | express authentication with full parameters | full-event correspondence fails |
| `var4` | registration limited to non-A/B hosts, `choosekey` | restrict which names the attacker can register | reflection trace still appears |
| `var5` | no server, raw key exchange | control for the "no certificate" case | degrades to the var1 attack |

### 7.2 Why registration is hard

The registration process of `var2` is essentially:

```proverif
let processK =
  in(c, (h: host, k: pkey));
  insert keys(h, k).
```

It lets **any host name be bound to any public key**. The attacker registers `a_3 ↦ pk(a_9)` and makes A talk
to `a_3`; the server dutifully signs "the key of `a_3` is `pk(a_9)`".

![var2 verification summary](../docs/images/runs/run-06-var2-summary.png)

The counterexample contains `get keys(a_3, pk(a_9))`: the attacker binds its own key, then relays A's messages to B.

`var3`/`var4` add full events, but the issue remains: `endBfull` and `beginBfull` do not correspond.
Authentication is not just "encryption was correct"; both parties must agree on **identity, session and nonces**.

## 8. Checking that a fix is real

After a fix, the easiest mistake is to read "all queries true" as "the protocol is secure". Three situations
make the tool report a false pass; this section gives the wrong pattern, the symptom and the correct approach.
All three checks are built into `src/fixed/` and `verify.ps1`.

### 8.1 Vacuity: the certificate may never be checked

```proverif
free ca: spkey.
free sskCA: sskey [private].
fun cert(identity, pkey): bitstring.
let (idX: identity, pkX: pkey) = checksign(certX, ca) in
```

Two problems:

1. `ca` and `spk(sskCA)` are unrelated free names, so `checksign(sign(m, sskCA), ca)` never reduces;
2. certificates are built with `cert(id, pk)` but matched as the pair `(id, pk)`.

The symptom is that `beginBparam`, `endAparam`, `beginAparam` and `endBparam` are **all unreachable**, and all
six property queries hold vacuously: the tool prints a wall of `true` while nothing has been verified.

The correct approach generates and publishes `pkCA = spk(skCA)` in `process`, signs certificates as pairs
`sign((id, pk), skCA)`, and matches with `let (=idB, pkB) = checksign(certB, pkCA)`. Add a reachability query
`query i: identity, r: identity, s: bitstring; event(endA(i,r,s)).` — only `not event(...) is false` proves the
event can happen.

### 8.2 Session ids must agree on both sides

If the responder generates its own `sessionId` while the initiator uses another, the cross-party query
`endB(i,r,s) ==> beginA(r,i,s)` must fail, because the two ids are essentially never equal.

The correct approach reuses the initiator's session id (`let sessionId = recvSessionId in`) and verifies with
cross-party queries.

### 8.3 The session key must be shared

```proverif
new sessionKey: bitstring;
out(c, senc(secretA, sessionKey))
```

`sessionKey` is neither sent to the peer nor derived from a shared nonce, so the attacker could never decrypt:
the secrecy query holds vacuously. Use the shared `Nb` as the session key instead.

### 8.4 Authentication queries must be cross-party

If `beginB` and `endB` both live in the initiator process, `endB(i,r,s) ==> beginB(i,r,s)` holds whenever the
process finishes; it says nothing about the responder taking part.

The correct approach compares events of the two parties: `endB(i,r,s) ==> beginA(r,i,s)` and
`endA(r,i,s) ==> beginB(i,r,s)`.

### 8.5 Result

![var3fix verification](../docs/images/runs/run-05-var3fix.png)

All 11 models (6 vulnerable, 5 fixed) behave as expected and can be re-run with [`verify.ps1`](../verify.ps1):

```powershell
.\verify.ps1
```

## 9. Conclusions and method

### 9.1 Three lessons for protocol design

1. **Identity and public key must be authenticated and bound inside the protocol.** As long as A accepts an
   arbitrary key as "B's", the MITM works;
2. **Key distribution and registration matter as much as the protocol body.** Correct certificate signing does
   not help if registration allows any binding;
3. **Authentication requires agreement on identity, session and nonces**, not merely unbroken encryption.

### 9.2 A reusable analysis workflow

1. state the threat model (Dolev-Yao here);
2. abstract the protocol into processes, keeping only algebraic properties of the primitives;
3. instrument events and express authentication as correspondences;
4. run the tool, read the counterexample, and translate every step back into protocol terms;
5. fix the protocol and verify again;
6. **check the verification itself**: events reachable, queries cross-party, keys really shared.

Step 6 is the easiest to skip: with the wrong query, the tool happily reports "all queries true".

### 9.3 Limitations

- the model covers protocol logic, not implementations (padding, timing, side channels);
- unbounded verification in ProVerif relies on approximations; conclusions hold "in the model";
- the choice of event parameters directly affects how results can be interpreted.

## References

- R. M. Needham, M. D. Schroeder. *Using Encryption for Authentication in Large Networks of Computers.* Communications of the ACM, 1978.
- G. Lowe. *An Attack on the Needham-Schroeder Public-Key Authentication Protocol.* Information Processing Letters, 1995.
- B. Blanchet, V. Cheval, M. Sylvestre. *ProVerif 2.05 Manual.* <https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf>

## Appendix: experiment screenshots

Terminal screenshots from the experiment (figures 1–13).

![Original record, figure 1](../docs/images/original/fig01.png)

![Original record, figure 2](../docs/images/original/fig02.png)

![Original record, figure 3](../docs/images/original/fig03.png)

![Original record, figure 4](../docs/images/original/fig04.png)

![Original record, figure 5](../docs/images/original/fig05.png)

![Original record, figure 6](../docs/images/original/fig06.png)

![Original record, figure 7](../docs/images/original/fig07.png)

![Original record, figure 8](../docs/images/original/fig08.png)

![Original record, figure 9](../docs/images/original/fig09.png)

![Original record, figure 10](../docs/images/original/fig10.png)

![Original record, figure 11](../docs/images/original/fig11.png)

![Original record, figure 12](../docs/images/original/fig12.png)

![Original record, figure 13](../docs/images/original/fig13.png)

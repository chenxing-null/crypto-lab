# Experiment 1: Formal Analysis of the Needham-Schroeder Public-Key Protocol in ProVerif

> [简体中文](report.md) | **English**
>
> This report is a condensed version of the original lab report (`.doc`); the original screenshots are kept
> in [`docs/images/original/`](../docs/images/original/). Section 5 records the re-run and the corrections:
> three of the original "fixed" models turned out to be unsound.

## 1. Goals

1. Install ProVerif;
2. analyse the Needham-Schroeder public-key protocol with ProVerif;
3. analyse and summarise the results.

## 2. Environment

- Original run: Windows 11 + WSL Ubuntu, ProVerif 2.05, Graphviz 2.43
- Re-run: Windows 11, ProVerif 2.05 (official Windows binary package)
- Scripting: PowerShell 5.1

## 3. Background

### 3.1 The Needham-Schroeder public-key protocol

![NS public-key protocol](../docs/images/protocol-flow.png)

Both parties are assumed to know each other's public key in advance; the three messages are:

```text
1. A → B : {Na, A}pkB
2. B → A : {Na, Nb}pkA
3. A → B : {Nb}pkB
```

`Na` and `Nb` are fresh nonces; `Nb` doubles as the session key. The flaw is in message 1: A simply takes
whatever key arrives on the public channel and never checks that it belongs to B.

### 3.2 ProVerif basics

ProVerif works in the Dolev-Yao model: primitives are declared with `fun`, their equations with `reduc`,
and the attacker controls the public channel `c`. Protocols are written as processes and properties as queries:

```proverif
query attacker(secret).                                                (* secrecy *)
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).  (* authentication *)
```

`inj-event` is the injective correspondence: each `end` needs a distinct `begin`, which rules out replay.
A caveat: if the `end` event is unreachable, `end ==> begin` holds **vacuously**, so a re-run must also
check that events can actually happen.

## 4. Procedure and results

### 4.1 Installation

ProVerif 2.05 and Graphviz were installed and checked with `proverif --help`:

![Original lab record (figure 1)](../docs/images/original/fig01.png)

### 4.2 Auditing `NS.pv`

The course model was read first to understand the message flow and the position of the events:

![Original lab record (figure 2)](../docs/images/original/fig02.png)

It defines begin/end events for both parties, four private secrets and six queries: responder
authentication, initiator authentication, and the secrecy of the four nonces.

### 4.3 Reproducing the attack

Running `proverif NS.pv`:

![Original lab record (figure 3)](../docs/images/original/fig03.png)

The man-in-the-middle attack found by ProVerif:

![MITM attack](../docs/images/mitm-attack.png)

1. A receives the attacker's key `pk(a)` (posing as B) and sends `{Na, pkA}pka`;
2. the attacker decrypts `(Na, pkA)` and forwards it encrypted under `pkB`;
3. B decrypts, replies `{Na, Nb}pkA`;
4. the attacker forwards this message to A unchanged;
5. A decrypts and replies `{Nb}pka`;
6. the attacker decrypts `Nb`, sends `{Nb}pkB` to B, B accepts and sends its two secrets, which the
   attacker decrypts with the nonces it already knows.

Query output:

```text
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

So **responder authentication fails and both responder nonces leak**, while the initiator's secrets stay secret.
Note that A never fires `endAparam` in this trace (it stops as soon as the received key is not `pkB`), so
"initiator authentication holds" only says the correspondence is valid for honest runs.

### 4.4 Fixing the protocol

The fix binds identity to key: public keys are no longer read from the channel directly, but obtained from
a certificate `sign((id, pk), skCA)` issued by a CA and verified before use.

![Original lab record (figure 4, original NSfix output)](../docs/images/original/fig04.png)

Note: the original `NSfix.pv` turned out to be **vacuous** on re-run (the certificate check never worked);
it has been rewritten, see 5.

### 4.5 The five variants

| Variant | Mechanism | Re-run result |
|---|---|---|
| `var1` | compact model, same as `NS.pv` | identical attack |
| `var2` | key server + dynamic registration | malicious host registration still enables a MITM |
| `var3` | richer interaction and full events | full-event correspondence fails |
| `var4` | registration limited to non-A/B hosts | other hosts can still be registered; reflection trace |
| `var5` | no server, raw public-key exchange | degrades to the var1 MITM |

Original records (figures 5–13: var1 result, var2 trace and fix result, var3/var4/var5 models and results):

![Original lab record (figure 5)](../docs/images/original/fig05.png)

![Original lab record (figure 6)](../docs/images/original/fig06.png)

![Original lab record (figure 7)](../docs/images/original/fig07.png)

![Original lab record (figure 8)](../docs/images/original/fig08.png)

![Original lab record (figure 9)](../docs/images/original/fig09.png)

![Original lab record (figure 10)](../docs/images/original/fig10.png)

![Original lab record (figure 11)](../docs/images/original/fig11.png)

![Original lab record (figure 12)](../docs/images/original/fig12.png)

![Original lab record (figure 13)](../docs/images/original/fig13.png)

## 5. Re-run and corrections

All 11 models (6 vulnerable, 5 fixed) were re-run with ProVerif 2.05. Three of the fixes did not hold:

| Model | Original report | Re-run |
|---|---|---|
| `NSfix` | sound | **Vacuous**: `ca` and `sk(sskCA)` are unrelated and certificates were built with `cert()` but matched as pairs, so all four events were unreachable; rewritten |
| `var2fix` | sound | Sound, but the original queries compared `beginB/endB` in one process (tautology); switched to cross-party queries |
| `var3fix` | sound | **Not sound**: the responder generated its own session id; now reuses the initiator's |
| `var4fix` | sound | Sound (its queries were already cross-party); reachability checks added |
| `var5fix` | sound | **Secrecy was vacuous**: secrets were encrypted under a `sessionKey` that was never transmitted; now uses `Nb` |

Two conventions also need care:

- in `NS.pv`, `var2` and `var5`, `endAparam` records the initiator's **own** key (`var2` hard-codes `A`),
  so it cannot be read as "the initiator authenticates the responder";
- the var2 counterexample binds the attacker's own key (`get keys(a_3, pk(a_9))`), not Bob's key as the
  original report stated.

The corrected models live in [`src/fixed/`](../src/fixed) and all models can be re-run with
[`verify.ps1`](../verify.ps1):

```powershell
.\verify.ps1
```

## 6. Conclusion

- ProVerif only needs an abstraction of the primitives and the message flow, and then searches for attacks
  automatically — far faster than manual code review;
- the lesson of NS is that identity must be strongly bound to the public key: even with a key server or
  certificates, a registration step that lets any host name be bound to any key brings the MITM back;
- a fix cannot be accepted from query outputs alone. One must also check that the authenticated events are
  reachable, that the authentication queries are cross-party, and that the key protecting the secrets is
  really shared by both parties — exactly the three defects found here.

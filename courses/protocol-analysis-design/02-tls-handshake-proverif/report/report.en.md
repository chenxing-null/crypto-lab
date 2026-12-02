# Experiment 2: Formal Analysis and Design of a TLS Handshake

> [简体中文](report.md) | **English**
>
> This experiment analyses a simplified TLS handshake: why one-way authentication falls to a man-in-the-middle,
> how three mutual-authentication fixes compare, and what it takes to reach forward secrecy and RoR
> (indistinguishability of the real key from a random value).
> All screenshots come from actual runs; the process screenshots are in the appendix.

## 1. Goals

1. formally analyse a simplified TLS handshake with ProVerif;
2. reproduce the MITM attack against one-way authentication and see why the *position* of authentication matters;
3. compare three mutual-authentication fixes and their costs;
4. analyse forward secrecy (leaking `skA` vs `skB`) and RoR security;
5. learn how ProVerif's `phase` and `choice` work, and where their limits are.

## 2. Security goals and formal definitions

### 2.1 Secrecy and authentication

- **Secrecy**: `query attacker(s)`; `not attacker(s[]) is true` means the attacker never learns `s`.
- **Authentication** is a correspondence between events, e.g.
  `query x: key, y: pkey; event(termClient(x,y)) ==> event(acceptsServer(x,y))`:
  whenever the client finishes, the server must already have accepted the same `(k, pk)`.
- **Injectivity** (`inj-event`) requires a one-to-one mapping, ruling out replay.

### 2.2 Forward secrecy

Forward secrecy asks: **after a long-term key leaks, are the sessions that already finished still safe?**

ProVerif models "the leak happens after the protocol" with `phase`:

```proverif
( (!clientA(...)) | (!serverB(...)) | (phase 1; out(c, skA)) )
```

The protocol runs in phase 0 and the long-term key is handed to the attacker only in phase 1.
The secrecy query is then renamed `attacker_p1`; if it is still false, the compromised key reveals the old secret.

### 2.3 RoR (Real-or-Random)

RoR is stronger than "the attacker does not learn the key": it requires that **the attacker cannot tell the real
session key from a random value**:

```proverif
new rand: key;
out(c, choice[k, rand])
```

`choice[k, rand]` means "the real world outputs `k`, the ideal world outputs `rand`", and ProVerif decides whether
the two processes are observationally equivalent. Note that **a model containing `choice` cannot contain other
`query` declarations** (`Queries are incompatible with choice`), so RoR needs its own model.

## 3. Protocol

![Simplified TLS handshake](../docs/images/handshake-flow.png)

```text
1. A → B : pkA
2. B → A : aenc(sign((pkX, pkB, k), skB), pkX)
3. A → B : senc(s, k)
```

- the client sends its public key `pkA`;
- the server generates a session key `k`, signs `(pkX, pkB, k)` with its signing key and encrypts the result under `pkX`;
- the client verifies the signature, extracts `k` and sends the secret `s` encrypted under `k`.

Security depends on two things: **whose key `pkX` really is**, and **whether the client checks what is signed**.

## 4. Modelling

### 4.1 Primitives and processes

The model reuses the course abstractions: symmetric encryption `senc/sdec`, public-key encryption `aenc/adec`,
signatures `sign/checksign`. The three steps become two processes:

```proverif
let clientA(pkA: pkey, skA: skey, pkB: spkey) =
  out(c, pkA);
  in(c, x: bitstring);
  let y = adec(x, skA) in
  let (=pkA, =pkB, k: key) = checksign(y, pkB) in
  event acceptsClient(k);
  out(c, senc(s, k));
  event termClient(k, pkA).

let serverB(pkB: spkey, skB: sskey, pkA: pkey) =
  in(c, pkX: pkey);
  if pkX = pkA then
    new k: key;
    event acceptsServer(k, pkX);
    out(c, aenc(sign((pkX, pkB, k), skB), pkX));
    in(c, x: bitstring);
    let z = sdec(x, k) in
    event termServer(k).
```

### 4.2 Three details that are easy to miss

1. **Events must be paired**: `acceptsClient/termClient` on the client and `acceptsServer/termServer` on the server;
   with only one side, an authentication query means nothing;
2. **Queries must be cross-party**: `termClient(k,pkA) ==> acceptsServer(k,pkX)` compares events of the two parties;
3. **Authentication needs identity matching**: `=pkA` and `if pkX = pkA` are the core of authentication — a signature
   only proves that someone holds the private key.

## 5. One-way authentication and the MITM

### 5.1 The attack

![Man-in-the-middle attack](../docs/images/mitm-attack.png)

1. the attacker intercepts `pkA`, generates its own key pair and sends `pkI` to the server;
2. the server does not check who `pkI` is; it generates `k'` and returns `aenc(sign((pkB,k'),skB), pkI)`;
3. the attacker decrypts the signature with its own key and **re-encrypts the same signed message** under `pkA`;
4. the client verifies the signature (which only mentions `pkB`, not `pkA`), accepts `k'` and sends `senc(s,k')`;
5. the attacker knows `k'` and decrypts `s`.

### 5.2 Result

![ex_handshake run](../docs/images/runs/run-01-mitm.png)

```text
The attacker has the message sdec(~M_4, ...) = s.
RESULT not attacker(s[]) is false.
```

## 6. Three ways to achieve mutual authentication

| Approach | Idea | Model | Result |
|---|---|---|---|
| CA certificate | the CA signs `sign((idA,pkA), skCA)` and the server verifies it | `ex_handshake_fix.pv` | `s` secret |
| Server-side check | the server only answers when `pkX = pkA` | `ex_handshake_annotated.pv` | `s` secret, authentication holds |
| Bind inside the signature | the server signs `pkX`; the client checks `=pkA` | `ex_handshake_annotated_fixed.pv`, `src/fixed/handshake_mutual_auth.pv` | `s` secret, authentication holds |

Trade-offs:

- **CA certificate** is closest to real TLS (client certificates) but introduces a trusted third party and
  certificate distribution;
- **Server-side check** is the simplest, but hard-codes the client identity in the server, which only works for a
  fixed pair of communicating parties;
- **Binding inside the signature** needs no third party: the server signs the `pkX` it received and the client
  checks that `pkX` equals itself — effectively making the server "read back" the identity it saw. This is the
  approach used by the final model.

One detail: `ex_handshake_annotated_fixed.pv` has its server-side `termServer` event commented out, so its
`inj-event(termServer ...)` query is vacuously true. Our
[`handshake_mutual_auth.pv`](../src/fixed/handshake_mutual_auth.pv) restores the event and adds four reachability
queries, which confirm that all four events really happen:

![Mutual-authentication verification](../docs/images/runs/run-02-mutual-auth.png)

## 7. Forward secrecy

### 7.1 Leaking the client key `skA`

```proverif
( (!clientA(...)) | (!serverB(...)) | (phase 1; out(c, skA)) )
```

The attacker records `q = aenc(sign((pkA,pkB,k),skB), pkA)`; after learning `skA` in phase 1 it decrypts the
signature, recovers `k`, and decrypts `senc(s,k)`.

![Leaking skA](../docs/images/runs/run-03-fs-ska.png)

Result: `not attacker_p1(s[]) is false` — forward secrecy **does not hold**.

### 7.2 Leaking the server key `skB`

With `skB` instead, the attacker can forge server signatures, but decrypting the recorded `q` still needs `skA`,
so the secret of finished sessions stays safe.

![Leaking skB](../docs/images/runs/run-04-fs-skb.png)

Result: `not attacker_p1(s[]) is true` — forward secrecy **holds**.

### 7.3 A boundary that must be stated

The `skB` result depends on the phase semantics: no new sessions start after phase 1. If sessions could still start
after the compromise, the attacker could forge a server response, make the client use a key `k'` it knows, and
recover `s`. In other words, **a leaked `skB` breaks server authentication, not the keys of past sessions**;
forward secrecy protects finished sessions, and does not mean "the protocol stays secure after a key leak".

The course model `ex_handshake_forward_secrecy_skB.pv` puts `out(c, skB)` at the very beginning, which is equivalent
to the attacker knowing `skB` from the start; its run leaks `s`. That is exactly the boundary of 7.3.

## 8. RoR: telling the real key from random

### 8.1 Model

Drop the other queries and let the client output the test value:

```proverif
new rand: key;
out(c, choice[k, rand])
```

- real world: the output is the real session key `k`;
- random world: the output is a fresh `rand`;
- if the attacker cannot distinguish them, RoR holds.

### 8.2 The replay distinguisher

Without freshness, the attacker replays the same server response to the client and both sessions use the same `k`:

![Replay breaks RoR](../docs/images/runs/run-05-ror-replay.png)

```text
The attacker tests whether choice[k_4,rand_4] is equal to choice[k_4,rand_5].
The result in the left-hand side is different from the result in the right-hand side.
RESULT Observational equivalence cannot be proved.
```

In the real world both outputs are `k`; in the random world they are two different `rand`s, so the attacker simply
compares them.

### 8.3 RoR with a nonce

The client generates `n` and sends `(pkA, n)`; the server signs `n` into the response. Replayed responses fail the
`n` check, and every session gets a different `k`:

![RoR after the nonce fix](../docs/images/runs/run-06-ror-nonce.png)

Result: `Observational equivalence is true` — RoR **holds**.

## 9. Conclusions

1. **Authentication must target identity**: a signature only proves that someone holds a private key; only by
   putting `pkX`/`pkA` into the signature and checking it on both sides can a MITM be stopped;
2. **The position of authentication matters**: the same check placed after key agreement, or missing on one side,
   leaves the attack intact;
3. **Forward secrecy depends on whose key leaks**: leaking `skA` exposes the session key directly, while leaking
   `skB` breaks future authentication but leaves past sessions safe — the two must not be conflated;
4. **RoR is stronger than "the key does not leak"**: without freshness, replay makes several sessions reuse one
   key, which the attacker can detect; a nonce fixes both replay and RoR;
5. Formal tools have boundaries too: `phase` builds "no new sessions after the leak" into the model, and `choice`
   cannot be combined with ordinary queries. Conclusions must be read with those assumptions in mind.

## Appendix: process screenshots

Terminal screenshots from the experiment (figures 1–19).

![Process screenshot 1](../docs/images/original/fig01.png)

![Process screenshot 2](../docs/images/original/fig02.jpg)

![Process screenshot 3](../docs/images/original/fig03.png)

![Process screenshot 4](../docs/images/original/fig04.png)

![Process screenshot 5](../docs/images/original/fig05.png)

![Process screenshot 6](../docs/images/original/fig06.png)

![Process screenshot 7](../docs/images/original/fig07.png)

![Process screenshot 8](../docs/images/original/fig08.png)

![Process screenshot 9](../docs/images/original/fig09.png)

![Process screenshot 10](../docs/images/original/fig10.png)

![Process screenshot 11](../docs/images/original/fig11.png)

![Process screenshot 12](../docs/images/original/fig12.jpg)

![Process screenshot 13](../docs/images/original/fig13.png)

![Process screenshot 14](../docs/images/original/fig14.png)

![Process screenshot 15](../docs/images/original/fig15.png)

![Process screenshot 16](../docs/images/original/fig16.png)

![Process screenshot 17](../docs/images/original/fig17.png)

![Process screenshot 18](../docs/images/original/fig18.png)

![Process screenshot 19](../docs/images/original/fig19.png)

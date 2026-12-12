# pq-envelope

pq-envelope is a generic non-interactive post-quantum protocol for onchain messaging. It uses a post-quantum key encapsulation mechanism (KEM) to establish a shared secret between the sender and recipient. The shared secret is then used to derive symmetric keys for encrypting and decrypting onchain messages. By only using expensive KEM for the initial key exchange, pq-envelope minimizes the gas overhead of subsequent messages.

## Overview

The complete protocol flow is illustrated below:

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over R: (sk_r, pk_r) = KEM.keygen(seed_r)
    R-->>S: pk_r

    Note over S,R: Channel open
    S->>S: (ct, ss) = KEM.encaps(pk_r)<br/>root = kdf(ss, ct || pk_r)<br/>(k_0, tag_0) = kdf(root, 0)
    S->>C: INIT = ct || aead(k_0, note_0)
    C-->>R: INIT
    R->>R: root = decaps(sk_r, ct)

    Note over S,R: Send note i
    S->>S: (k_i) = kdf(root, i)<br/>i += 1
    S->>C: DATA = aead(k_i, note_i)
    C-->>R: DATA
    R->>R: dec(aead(k_i, note_i))

    Note over S,R: Rekey
    S->>C: INIT (new encaps, epoch e+1)
    C-->>R: INIT
```

## Message Tagging

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over R: after INIT, per channel:<br/>precompute tag_(i+1) .. tag_(i+W)

    Note over S,R: Send note i
    S->>S: k_i = KDF(root, "key" || i)<br/>tag_i = KDF(root, "tag" || i)
    S->>C: DATA = tag_i || AEAD(k_i, note_i)
    C-->>R: DATA
    R->>R: lookup tag_i -> (channel, i)<br/>decrypt with k_i, slide window
```

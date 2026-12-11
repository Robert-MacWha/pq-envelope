# PQ onchain messages

Basic pq protocol for onchain messages.

## Overview

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over R: (sk_r, pk_r) = KEM.KeyGen(seed_r)
    R-->>S: pk_r

    Note over S,R: Channel open
    S->>S: (ct, ss) = KEM.Encaps(pk_r)<br/>root = HKDF(ss, ct || pk_r)<br/>(k_0, tag_0) = KDF(root, 0)
    S->>C: INIT = ct || AEAD(k_0, note_0)
    C-->>R: INIT
    R->>R: root = Decaps(sk_r, ct)<br/>precompute tag_1 .. tag_W

    Note over S,R: Send note i
    S->>S: (k_i, tag_i) = KDF(root, i)<br/>i += 1
    S->>C: DATA = tag_i || AEAD(k_i, note_i)
    C-->>R: DATA
    R->>R: lookup tag_i, decrypt

    Note over S,R: Rekey
    S->>C: INIT (new Encaps, epoch e+1)
    C-->>R: INIT
```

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

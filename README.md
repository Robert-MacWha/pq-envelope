# pq-envelope

pq-envelope is a generic non-interactive post-quantum protocol for onchain messaging. It uses a post-quantum key encapsulation mechanism (KEM) to establish a shared secret between the sender and recipient. The shared secret is then used to derive symmetric keys for encrypting and decrypting onchain messages. By only using expensive KEM for the initial key exchange, pq-envelope minimizes the gas overhead of subsequent messages.

## Overview

The complete protocol flow is illustrated below:

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over R: (dk, ek) = kem.keygen(seed)
    R-->>S: ek

    Note over S,R: Channel open
    S->>S: (ct, ss) = kem.encaps(ek)<br/>root = kdf.extract(ID, ss)<br/>conf = kdf.expand(root, "confirm")
    S->>C: INIT = ct || conf
    C-->>R: INIT
    R->>R: ss = kem.decaps(dk, ct)<br/>root = kdf.extract(ID, ss)<br/>reject if conf does not match

    Note over S,R: Send note i
    S->>S: k_i = kdf.expand(root, "key" || i)
    S->>C: DATA = aead(k_i, note_i)
    C-->>R: DATA
    R->>R: trial decrypt with k_j for each j in window<br/>slide window

    Note over S,R: Rekey
    S->>C: INIT (new channel)
    C-->>R: INIT
```

## Message Tagging

Tags are optional prefixes derived from the shared secret. A tag lets the recipient find messages more efficiently through lookups instead of trial decryption.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over S,R: Send note i
    S->>S: k_i = kdf.expand(root, "key" || i)<br/>tag_i = kdf.expand(root, "tag" || i)
    S->>C: DATA = (tag_i, aead(k_i, note_i))
    C-->>R: DATA
    R->>R: lookup tag_i -> (channel, i)<br/>open_at(i, ct), slide window
```

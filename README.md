# pq-envelope

pq-envelope is a generic non-interactive post-quantum protocol for onchain messaging. 

Uses a post-quantum key encapsulation mechanism (KEM) to establish a shared secret between the sender and recipient. The shared secret is then used to derive symmetric keys for encrypting and decrypting onchain messages. By only using expensive KEM for the initial key exchange, pq-envelope minimizes the gas overhead of subsequent messages.

## Example

```rust
use pq_envelope::{Envelope, backend::rust_crypto::RustCryptoSuite};

// Recipient generates a key pair and publishes `ek`
let mut rng = rand::rng();
let (dk, ek) = RustCryptoSuite::keygen(&mut rng);

// Sender opens a channel and seals a message
let recovery_secret = [5; 32];
let (init, mut send_ch, mut replies_ch) =
    RustCryptoSuite::open_channel(&ek, &mut rng, &recovery_secret);
let data = send_ch.seal(b"message").unwrap();

// Recipient accepts the channel, opens the message, and replies
let (mut reply_ch, mut recv_ch) = RustCryptoSuite::accept(&dk, &init).unwrap();
assert_eq!(recv_ch.open(&data).unwrap(), b"message");

let reply = reply_ch.seal(b"reply").unwrap();
assert_eq!(replies_ch.open(&reply).unwrap(), b"reply");
```

## Protocols

Message sizes in bytes for each suite.

| Suite             | KEM    | KDF         | AEAD            | DSA       | Public Key | INIT | DATA   | Tag | AUTH |
| ----------------- | ------ | ----------- | --------------- | --------- | ---------- | ---- | ------ | --- | ---- |
| `RustCryptoSuite` | X-Wing | HKDF-SHA256 | AES-256-GCM-SIV | ML-DSA-44 | 1216       | 1185 | n + 16 | 8   | 3748 |

## Overview

The complete protocol flow is illustrated below.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over R: (dk, ek) = kem.keygen(seed)
    R-->>S: ek

    Note over S,R: Channel open
    S->>S: (ct, ss) = kem.encaps(ek)<br/>root = kdf.extract(ID, ss || ct || ek)<br/>conf = kdf.expand(root, "confirm")<br/>k_rec = kdf.expand(kdf.extract(ID, recovery_secret), "recover" || ct)<br/>rec = aead(k_rec, root)
    S->>C: INIT = len(rec) || rec || conf || ct
    C-->>R: INIT
    R->>R: ss = kem.decaps(dk, ct)<br/>root = kdf.extract(ID, ss || ct || ek)

    Note over S,R: Send note i
    S->>S: k_i = kdf.expand(root, "key" || 0 || i)
    S->>C: DATA = aead(k_i, note_i)
    C-->>R: DATA
    R->>R: trial decrypt with k_j for each j in window<br/>slide window

    Note over S,R: Reply note i
    R->>R: k_i = kdf.expand(root, "key" || 1 || i)
    R->>C: DATA = aead(k_i, note_i)
    C-->>S: DATA
    S->>S: trial decrypt with k_j for each j in window<br/>slide window

    Note over S,R: Rekey
    S->>C: INIT (new channel)
    C-->>R: INIT
```

### Sender Recovery

INIT messages carry the encrypted channel root under a key derived from the sender's seed. A sender who has lost their state can scan INITs, recover the root for each of their channels, and resume sending messages without needing to interact with the recipient.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain

    Note over S: Recover from seed
    C-->>S: INIT = len(rec) || rec || conf || ct
    S->>S: k_rec = kdf.expand(kdf.extract(ID, recovery_secret), "recover" || ct)<br/>root = open rec with k_rec
    C-->>S: DATA
    S->>S: trial decrypt
```


### Addons

#### Message Tagging

Recipients by default must try decrypting each incoming messages with all candidate keys within the current window (`messages.len * channels.len * window_size`). Tags are optional prefixes derived from the shared secret which allow the recipient to quickly identify the correct key for a message.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over S,R: Send note i
    S->>S: k_i = kdf.expand(root, "key" || dir || i)<br/>tag_i = kdf.expand(root, "tag" || dir || i)
    S->>C: DATA = (tag_i, aead(k_i, note_i))
    C-->>R: DATA
    R->>R: lookup tag_i -> (channel, i)<br/>open_at(i, ct), slide window
```

#### Sender Authentication

Channels are anonymous by default. A sender can choose to authenticate themselves by sending an AUTH message, which signs over the channel root. This proves to the recipient that the holder of the signing key vouches for the channel, and for every message sent on it, before or after the AUTH.

AUTH does not sign individual messages. Any party that knows the channel root can write messages on it. This includes the recipient and anyone holding the sender's recovery seed.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Chain
    participant R as Recipient

    Note over S,R: Authenticate channel
    S->>S: bind = kdf.expand(root, "auth-bind")<br/>sig = sign(sk, "auth" || ID || vk || bind)<br/>k_auth = kdf.expand(root, "auth-key")
    S->>C: AUTH = aead(k_auth, vk || sig)
    C-->>R: AUTH
    R->>R: open with k_auth, verify sig<br/>decide whether to trust vk
```

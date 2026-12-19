# Reference implementation

A small Python implementation of EC-PQAI version 1, written to be read next
to the specification and to produce test vectors. It is not for production
use: it makes no attempt to run in constant time or to erase secrets.

It shares no code with the library. A vector that both agree on is unlikely
to be wrong in the same way in both.

## Scope

Covered so far: framing and labels, key derivation, padding, message
objects with key commitment, the key schedule of a session (setup
derivation, epochs, message keys), the encodings of published keys and of
the setup, packets, device list entries, membership entries of
conversations, history capsules, links and rotation, and attachment streams.

Not covered yet: key encapsulation, signatures, the rules of device lists
and of membership chains,
transparency and policy. The session functions take shared secrets and encoded
structures as inputs.

## Use

Python 3.11 or later and the `cryptography` package (`pip install -r requirements.txt`).

```sh
cd reference
python3 -m unittest discover -s tests -t .
python3 generate_vectors.py            # rewrite vectors/ec-pqai-v1.json
python3 generate_vectors.py --check    # fail if the file is out of date
```

`vectors/ec-pqai-v1.json` holds hexadecimal inputs and outputs. All inputs
are fixed byte patterns, so the file is reproducible.

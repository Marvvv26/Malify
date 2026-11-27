#!/usr/bin/env python3
"""Generate the Ed25519 key pair used to sign definitions.

  * Put the PRIVATE key in the repo secret MALIFY_SIGNING_KEY
    (Settings -> Secrets and variables -> Actions). Never commit it.
  * Put the PUBLIC key in malify/config.py (definitions_public_key default) or run
    `malify config set definitions_public_key <public key>` on each client.
"""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sk = Ed25519PrivateKey.generate()
priv = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                        serialization.NoEncryption())
pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
print("PRIVATE (secret MALIFY_SIGNING_KEY):", base64.b64encode(priv).decode())
print("PUBLIC  (definitions_public_key):    ", base64.b64encode(pub).decode())

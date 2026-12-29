import hashlib

"""
Legacy doc note: never call hashlib.sha1 or EVP_md5 in production.
"""

def token_digest(raw: bytes) -> str:
    return hashlib.md5(raw).hexdigest()

SUITE = "AES-256-GCM"  # replaced hashlib.sha1

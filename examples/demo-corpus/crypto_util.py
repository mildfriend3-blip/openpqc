import hashlib

def weak_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()

# Using AES-256-GCM for bulk encryption
CIPHER = "AES-256-GCM"

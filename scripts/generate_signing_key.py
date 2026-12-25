from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

private=Ed25519PrivateKey.generate()
Path("data/keys").mkdir(parents=True,exist_ok=True)
Path("data/keys/report-ed25519-private.pem").write_bytes(private.private_bytes(
    serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
Path("data/keys/report-ed25519-public.pem").write_bytes(private.public_key().public_bytes(
    serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
print("Created data/keys/report-ed25519-private.pem and public.pem")
print("Keep the private key offline or in a secrets manager. Never commit it.")

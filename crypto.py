
import json
import hmac
import hashlib
import random

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519


def generate_key_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def load_private_key(path):
    with open(path, "rb") as file:
        return serialization.load_pem_private_key(file.read(), password=None)


def load_public_key(path):
    with open(path, "rb") as file:
        return serialization.load_pem_public_key(file.read())


def save_private_key(private_key, path):
    data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open(path, "wb") as file:
        file.write(data)


def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")


def deserialize_public_key(data):
    return serialization.load_pem_public_key(data.encode("utf-8"))


def signed_data(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(private_key, data):
    return private_key.sign(
        signed_data(data),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify(public_key, data, signature):
    try:
        public_key.verify(
            signature,
            signed_data(data),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def generate_hmac(mac_key, data):
    return hmac.new(
        mac_key,
        signed_data(data),
        hashlib.sha256
    ).digest()


def verify_hmac(mac_key, data, tag):
    expected_tag = generate_hmac(mac_key, data)
    return hmac.compare_digest(expected_tag, tag)


def generate_keystream(session_key, sequence_number, length):
    seed = int.from_bytes(session_key, byteorder="big") + sequence_number

    generator = random.Random(seed)

    return bytes(
        generator.getrandbits(8)
        for _ in range(length)
    )


def encrypt_message(session_key, sequence_number, plaintext):
    keystream = generate_keystream(
        session_key,
        sequence_number,
        len(plaintext)
    )

    return bytes(
        a ^ b
        for a, b in zip(plaintext, keystream)
    )


def decrypt_message(session_key, sequence_number, ciphertext):
    return encrypt_message(session_key, sequence_number, ciphertext)


def generate_dh_key_pair():
    private_key = x25519.X25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_dh_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")


def deserialize_dh_public_key(data):
    public_key = serialization.load_pem_public_key(data.encode("utf-8"))

    if not isinstance(public_key, x25519.X25519PublicKey):
        raise ValueError("Invalid X25519 public key")

    return public_key


def derive_shared_secret(private_key, peer_public_key):
    return private_key.exchange(peer_public_key)

def derive_mac_key(shared_secret):
    return hmac.new(
        shared_secret,
        b"authentication",
        hashlib.sha256
    ).digest()
"""Invented example for tests."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def seal(public_key, data):
    return public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


def agree(peer_public):
    me = X25519PrivateKey.generate()
    return me.exchange(peer_public)


API = "https://api.shop.example.com/v1"

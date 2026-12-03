"""Key handling for the example.com signing service."""
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from Crypto.PublicKey import RSA, ECC
import paramiko


def make_rsa():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())


def make_ed():
    return Ed25519PrivateKey.generate()


def make_kex():
    return X25519PrivateKey.generate()


def legacy_keys():
    a = RSA.generate(2048)
    b = ECC.generate(curve='P-384')
    return a, b


def ssh_key():
    return paramiko.RSAKey.generate(bits=3072)


def wrap(pub, data):
    return pub.encrypt(data, padding.OAEP(mgf=None, algorithm=None, label=None))

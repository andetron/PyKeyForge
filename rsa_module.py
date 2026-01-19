# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

"""
RSA cryptography module.
Handles RSA key generation, encryption, decryption, signing, and verification.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
try:
    from Crypto.PublicKey import RSA as CryptoRSA
    from Crypto.Util.number import inverse, GCD
except ImportError:
    # pycryptodome installs as Cryptodome on some systems
    from Cryptodome.PublicKey import RSA as CryptoRSA
    from Cryptodome.Util.number import inverse, GCD
import math
from typing import Tuple, Optional, Dict
from utils import int_to_hex, hex_to_int


class RSAKeyComponents:
    """Container for RSA key components."""
    def __init__(self, p=None, q=None, n=None, e=None, d=None, 
                 dmp1=None, dmq1=None, iqmp=None):
        self.p = p
        self.q = q
        self.n = n
        self.e = e
        self.d = d
        self.dmp1 = dmp1  # d mod (p-1)
        self.dmq1 = dmq1  # d mod (q-1)
        self.iqmp = iqmp  # q^-1 mod p


def generate_rsa_key(key_size: int = 2048) -> Tuple[object, RSAKeyComponents]:
    """
    Generate RSA key pair and extract components.
    Returns: (private_key_object, RSAKeyComponents)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    # Extract components
    private_numbers = private_key.private_numbers()
    public_numbers = private_numbers.public_numbers
    
    components = RSAKeyComponents(
        p=private_numbers.p,
        q=private_numbers.q,
        n=public_numbers.n,
        e=public_numbers.e,
        d=private_numbers.d,
        dmp1=private_numbers.dmp1,
        dmq1=private_numbers.dmq1,
        iqmp=private_numbers.iqmp
    )
    
    return private_key, components


def deduce_from_pqe(p: int, q: int, e: int) -> RSAKeyComponents:
    """
    Deduce RSA key components from p, q, and e.
    """
    n = p * q
    phi = (p - 1) * (q - 1)
    
    # Check if e and phi are coprime
    if GCD(e, phi) != 1:
        raise ValueError("e and φ(n) must be coprime")
    
    d = inverse(e, phi)
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = inverse(q, p)
    
    return RSAKeyComponents(p=p, q=q, n=n, e=e, d=d, 
                           dmp1=dmp1, dmq1=dmq1, iqmp=iqmp)


def deduce_from_ne(n: int, e: int) -> RSAKeyComponents:
    """
    Attempt to deduce RSA key components from n and e.
    This only works for small n values (factorization).
    """
    # Try to factor n (only works for small values)
    p, q = factor_n(n)
    
    if p is None or q is None:
        # Return partial components
        return RSAKeyComponents(n=n, e=e)
    
    # If factorization succeeded, deduce the rest
    return deduce_from_pqe(p, q, e)


def factor_n(n: int, max_attempts: int = 1000000) -> Tuple[Optional[int], Optional[int]]:
    """
    Attempt to factor n into p and q.
    Only works for small n values.
    """
    if n < 4:
        return None, None
    
    # Try small factors first
    for i in range(2, min(max_attempts, int(math.sqrt(n)) + 1)):
        if n % i == 0:
            return i, n // i
    
    return None, None


def private_key_to_pem(private_key) -> str:
    """Convert private key to PEM format."""
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return pem.decode('utf-8')


def private_key_to_der(private_key) -> bytes:
    """Convert private key to DER format."""
    der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return der


def public_key_to_pem(public_key) -> str:
    """Convert public key to PEM format."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode('utf-8')


def public_key_to_der(public_key) -> bytes:
    """Convert public key to DER format."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return der


def load_private_key_from_pem(pem_data: str):
    """Load private key from PEM format."""
    private_key = serialization.load_pem_private_key(
        pem_data.encode('utf-8'),
        password=None,
        backend=default_backend()
    )
    return private_key


def load_private_key_from_der(der_data: bytes):
    """Load private key from DER format."""
    private_key = serialization.load_der_private_key(
        der_data,
        password=None,
        backend=default_backend()
    )
    return private_key


def load_public_key_from_pem(pem_data: str):
    """Load public key from PEM format."""
    public_key = serialization.load_pem_public_key(
        pem_data.encode('utf-8'),
        backend=default_backend()
    )
    return public_key


def load_public_key_from_der(der_data: bytes):
    """Load public key from DER format."""
    public_key = serialization.load_der_public_key(
        der_data,
        backend=default_backend()
    )
    return public_key


def extract_components_from_private_key(private_key) -> RSAKeyComponents:
    """Extract RSA components from a private key object."""
    private_numbers = private_key.private_numbers()
    public_numbers = private_numbers.public_numbers
    
    return RSAKeyComponents(
        p=private_numbers.p,
        q=private_numbers.q,
        n=public_numbers.n,
        e=public_numbers.e,
        d=private_numbers.d,
        dmp1=private_numbers.dmp1,
        dmq1=private_numbers.dmq1,
        iqmp=private_numbers.iqmp
    )


def get_public_key_from_private(private_key):
    """Extract public key from private key."""
    return private_key.public_key()


def rsa_encrypt(public_key, plaintext: bytes, algorithm: str = "OAEP-SHA256") -> bytes:
    """
    Encrypt data using RSA.
    Algorithms: PKCS1v15, OAEP-SHA1, OAEP-SHA256, OAEP-SHA512
    """
    if algorithm == "PKCS1v15":
        ciphertext = public_key.encrypt(
            plaintext,
            padding.PKCS1v15()
        )
    elif algorithm == "OAEP-SHA1":
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None
            )
        )
    elif algorithm == "OAEP-SHA256":
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    elif algorithm == "OAEP-SHA512":
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA512()),
                algorithm=hashes.SHA512(),
                label=None
            )
        )
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    return ciphertext


def rsa_decrypt(private_key, ciphertext: bytes, algorithm: str = "OAEP-SHA256") -> bytes:
    """
    Decrypt data using RSA.
    Algorithms: PKCS1v15, OAEP-SHA1, OAEP-SHA256, OAEP-SHA512
    """
    if algorithm == "PKCS1v15":
        plaintext = private_key.decrypt(
            ciphertext,
            padding.PKCS1v15()
        )
    elif algorithm == "OAEP-SHA1":
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None
            )
        )
    elif algorithm == "OAEP-SHA256":
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    elif algorithm == "OAEP-SHA512":
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA512()),
                algorithm=hashes.SHA512(),
                label=None
            )
        )
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    return plaintext


def rsa_sign(private_key, message: bytes, algorithm: str = "PSS-SHA256") -> bytes:
    """
    Sign message using RSA.
    Algorithms: PKCS1v15-SHA256, PSS-SHA256, PSS-SHA512
    """
    if algorithm == "PKCS1v15-SHA256":
        signature = private_key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
    elif algorithm == "PKCS1v15-SHA512":
        signature = private_key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA512()
        )
    elif algorithm == "PSS-SHA256":
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    elif algorithm == "PSS-SHA512":
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA512()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA512()
        )
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    return signature


def rsa_verify(public_key, message: bytes, signature: bytes, algorithm: str = "PSS-SHA256") -> bool:
    """
    Verify RSA signature.
    Returns True if valid, False otherwise.
    """
    try:
        if algorithm == "PKCS1v15-SHA256":
            public_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
        elif algorithm == "PKCS1v15-SHA512":
            public_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hashes.SHA512()
            )
        elif algorithm == "PSS-SHA256":
            public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
        elif algorithm == "PSS-SHA512":
            public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA512()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA512()
            )
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        return True
    except Exception:
        return False

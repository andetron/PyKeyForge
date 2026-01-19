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
ECC (Elliptic Curve Cryptography) module.
Handles ECC key generation, signing, and verification.
"""

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from typing import Tuple, Optional, Dict


class ECCKeyComponents:
    """Container for ECC key components."""
    def __init__(self, curve_name=None, private_key_int=None, 
                 public_key_x=None, public_key_y=None):
        self.curve_name = curve_name
        self.private_key_int = private_key_int
        self.public_key_x = public_key_x
        self.public_key_y = public_key_y


# Supported curves
CURVES = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
    "P-521": ec.SECP521R1(),
    "secp256k1": ec.SECP256K1(),
}

# Curve parameters (for display)
CURVE_PARAMS = {
    "P-256": {
        "name": "NIST P-256 (secp256r1)",
        "field": "Prime field",
        "prime": "0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        "a": "0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
        "b": "0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
        "order": "0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    },
    "P-384": {
        "name": "NIST P-384 (secp384r1)",
        "field": "Prime field",
        "prime": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
        "a": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
        "b": "0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
        "order": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    },
    "P-521": {
        "name": "NIST P-521 (secp521r1)",
        "field": "Prime field",
        "prime": "0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "a": "0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC",
        "b": "0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
        "order": "0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
    },
    "secp256k1": {
        "name": "secp256k1 (Bitcoin curve)",
        "field": "Prime field",
        "prime": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
        "a": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "b": "0x0000000000000000000000000000000000000000000000000000000000000007",
        "order": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
    },
    "Ed25519": {
        "name": "Ed25519 (Edwards curve)",
        "field": "Prime field",
        "prime": "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
        "equation": "-x^2 + y^2 = 1 - (121665/121666)x^2y^2",
        "order": "0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
    }
}


def generate_ecc_key(curve_name: str = "P-256") -> Tuple[object, ECCKeyComponents]:
    """
    Generate ECC key pair and extract components.
    Returns: (private_key_object, ECCKeyComponents)
    """
    if curve_name == "Ed25519":
        # Ed25519 uses a different API
        private_key = ed25519.Ed25519PrivateKey.generate()
        
        # Extract private key bytes
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        private_key_int = int.from_bytes(private_bytes, byteorder='big')
        
        # Extract public key bytes
        public_key = private_key.public_key()
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        # Ed25519 public key is 32 bytes, not (x, y) coordinates
        public_key_int = int.from_bytes(public_bytes, byteorder='big')
        
        components = ECCKeyComponents(
            curve_name=curve_name,
            private_key_int=private_key_int,
            public_key_x=public_key_int,  # For Ed25519, we store the full public key here
            public_key_y=None
        )
    else:
        # Standard NIST curves
        curve = CURVES[curve_name]
        private_key = ec.generate_private_key(curve, default_backend())
        
        # Extract components
        private_numbers = private_key.private_numbers()
        public_numbers = private_numbers.public_numbers
        
        components = ECCKeyComponents(
            curve_name=curve_name,
            private_key_int=private_numbers.private_value,
            public_key_x=public_numbers.x,
            public_key_y=public_numbers.y
        )
    
    return private_key, components


def private_key_to_pem(private_key, curve_name: str) -> str:
    """Convert ECC private key to PEM format."""
    if curve_name == "Ed25519":
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    else:
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    return pem.decode('utf-8')


def private_key_to_der(private_key, curve_name: str) -> bytes:
    """Convert ECC private key to DER format."""
    if curve_name == "Ed25519":
        der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    else:
        der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    return der


def public_key_to_pem(public_key, curve_name: str) -> str:
    """Convert ECC public key to PEM format."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode('utf-8')


def public_key_to_der(public_key, curve_name: str) -> bytes:
    """Convert ECC public key to DER format."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return der


def load_private_key_from_pem(pem_data: str):
    """Load ECC private key from PEM format."""
    try:
        # Try Ed25519 first
        private_key = serialization.load_pem_private_key(
            pem_data.encode('utf-8'),
            password=None,
            backend=default_backend()
        )
        return private_key
    except Exception as e:
        raise ValueError(f"Failed to load private key: {e}")


def load_private_key_from_der(der_data: bytes):
    """Load ECC private key from DER format."""
    try:
        private_key = serialization.load_der_private_key(
            der_data,
            password=None,
            backend=default_backend()
        )
        return private_key
    except Exception as e:
        raise ValueError(f"Failed to load private key: {e}")


def load_public_key_from_pem(pem_data: str):
    """Load ECC public key from PEM format."""
    try:
        public_key = serialization.load_pem_public_key(
            pem_data.encode('utf-8'),
            backend=default_backend()
        )
        return public_key
    except Exception as e:
        raise ValueError(f"Failed to load public key: {e}")


def load_public_key_from_der(der_data: bytes):
    """Load ECC public key from DER format."""
    try:
        public_key = serialization.load_der_public_key(
            der_data,
            backend=default_backend()
        )
        return public_key
    except Exception as e:
        raise ValueError(f"Failed to load public key: {e}")


def extract_components_from_private_key(private_key) -> Tuple[ECCKeyComponents, str]:
    """
    Extract ECC components from a private key object.
    Returns: (ECCKeyComponents, curve_name)
    """
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        # Ed25519
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        private_key_int = int.from_bytes(private_bytes, byteorder='big')
        
        public_key = private_key.public_key()
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        public_key_int = int.from_bytes(public_bytes, byteorder='big')
        
        components = ECCKeyComponents(
            curve_name="Ed25519",
            private_key_int=private_key_int,
            public_key_x=public_key_int,
            public_key_y=None
        )
        return components, "Ed25519"
    else:
        # Standard EC curves
        private_numbers = private_key.private_numbers()
        public_numbers = private_numbers.public_numbers
        
        # Determine curve name
        curve = private_key.curve
        curve_name = None
        for name, crv in CURVES.items():
            if crv.name == curve.name:
                curve_name = name
                break
        
        if curve_name is None:
            curve_name = curve.name
        
        components = ECCKeyComponents(
            curve_name=curve_name,
            private_key_int=private_numbers.private_value,
            public_key_x=public_numbers.x,
            public_key_y=public_numbers.y
        )
        return components, curve_name


def get_public_key_from_private(private_key):
    """Extract public key from private key."""
    return private_key.public_key()


def ecc_sign(private_key, message: bytes, curve_name: str, algorithm: str = "ECDSA-SHA256") -> bytes:
    """
    Sign message using ECC.
    For Ed25519: only EdDSA is supported
    For other curves: ECDSA with various hash algorithms
    """
    if curve_name == "Ed25519":
        # Ed25519 only supports EdDSA
        signature = private_key.sign(message)
    else:
        # ECDSA
        if algorithm == "ECDSA-SHA256":
            signature = private_key.sign(
                message,
                ec.ECDSA(hashes.SHA256())
            )
        elif algorithm == "ECDSA-SHA384":
            signature = private_key.sign(
                message,
                ec.ECDSA(hashes.SHA384())
            )
        elif algorithm == "ECDSA-SHA512":
            signature = private_key.sign(
                message,
                ec.ECDSA(hashes.SHA512())
            )
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    return signature


def ecc_verify(public_key, message: bytes, signature: bytes, 
               curve_name: str, algorithm: str = "ECDSA-SHA256") -> bool:
    """
    Verify ECC signature.
    Returns True if valid, False otherwise.
    """
    try:
        if curve_name == "Ed25519":
            # Ed25519 only supports EdDSA
            public_key.verify(signature, message)
        else:
            # ECDSA
            if algorithm == "ECDSA-SHA256":
                public_key.verify(
                    signature,
                    message,
                    ec.ECDSA(hashes.SHA256())
                )
            elif algorithm == "ECDSA-SHA384":
                public_key.verify(
                    signature,
                    message,
                    ec.ECDSA(hashes.SHA384())
                )
            elif algorithm == "ECDSA-SHA512":
                public_key.verify(
                    signature,
                    message,
                    ec.ECDSA(hashes.SHA512())
                )
            else:
                raise ValueError(f"Unsupported algorithm: {algorithm}")
        return True
    except Exception:
        return False


def get_curve_parameters(curve_name: str) -> Dict:
    """Get curve parameters for display."""
    return CURVE_PARAMS.get(curve_name, {})

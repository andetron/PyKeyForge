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
Hashing module.
Handles various hash algorithms.
"""

import hashlib
from typing import Dict


# Supported hash algorithms
HASH_ALGORITHMS = [
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "BLAKE2b",
    "BLAKE2s",
]


def compute_hash(data: bytes, algorithm: str) -> bytes:
    """
    Compute hash of data using specified algorithm.
    Returns hash as bytes.
    """
    algorithm = algorithm.upper().replace("-", "")
    
    if algorithm == "MD5":
        h = hashlib.md5()
    elif algorithm == "SHA1":
        h = hashlib.sha1()
    elif algorithm == "SHA224":
        h = hashlib.sha224()
    elif algorithm == "SHA256":
        h = hashlib.sha256()
    elif algorithm == "SHA384":
        h = hashlib.sha384()
    elif algorithm == "SHA512":
        h = hashlib.sha512()
    elif algorithm == "SHA3224":
        h = hashlib.sha3_224()
    elif algorithm == "SHA3256":
        h = hashlib.sha3_256()
    elif algorithm == "SHA3384":
        h = hashlib.sha3_384()
    elif algorithm == "SHA3512":
        h = hashlib.sha3_512()
    elif algorithm == "BLAKE2B":
        h = hashlib.blake2b()
    elif algorithm == "BLAKE2S":
        h = hashlib.blake2s()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    
    h.update(data)
    return h.digest()


def get_hash_info(algorithm: str) -> Dict:
    """Get information about a hash algorithm."""
    algorithm = algorithm.upper().replace("-", "")
    
    info = {
        "MD5": {"size": 128, "description": "MD5 (insecure, for legacy use only)"},
        "SHA1": {"size": 160, "description": "SHA-1 (insecure, for legacy use only)"},
        "SHA224": {"size": 224, "description": "SHA-224"},
        "SHA256": {"size": 256, "description": "SHA-256"},
        "SHA384": {"size": 384, "description": "SHA-384"},
        "SHA512": {"size": 512, "description": "SHA-512"},
        "SHA3224": {"size": 224, "description": "SHA3-224"},
        "SHA3256": {"size": 256, "description": "SHA3-256"},
        "SHA3384": {"size": 384, "description": "SHA3-384"},
        "SHA3512": {"size": 512, "description": "SHA3-512"},
        "BLAKE2B": {"size": 512, "description": "BLAKE2b (64-byte digest)"},
        "BLAKE2S": {"size": 256, "description": "BLAKE2s (32-byte digest)"},
    }
    
    return info.get(algorithm, {"size": 0, "description": "Unknown"})

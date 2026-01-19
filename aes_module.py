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
AES Module Backend
Provides functions for AES key generation and GCM encryption/decryption.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typing import Tuple

def generate_aes_key(size_bits: int = 256) -> bytes:
    """
    Generate a random AES key.
    
    Args:
        size_bits: Key size in bits (128, 192, or 256).
        
    Returns:
        bytes: The generated key.
    """
    if size_bits not in [128, 192, 256]:
        raise ValueError("Invalid AES key size. Must be 128, 192, or 256 bits.")
    return AESGCM.generate_key(bit_length=size_bits)

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt data using AES-GCM.
    
    Args:
        key: The AES key (bytes).
        plaintext: The data to encrypt (bytes).
        
    Returns:
        bytes: nonce + ciphertext + tag (concatenated).
        AESGCM.encrypt returns ciphertext + tag. We prepend nonce.
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12) # 96-bit nonce is recommended for GCM
    
    # encrypt returns ciphertext + tag
    ct = aesgcm.encrypt(nonce, plaintext, None)
    
    return nonce + ct

def aes_decrypt(key: bytes, data: bytes) -> bytes:
    """
    Decrypt data using AES-GCM.
    
    Args:
        key: The AES key (bytes).
        data: The encrypted data (nonce + ciphertext + tag) as bytes.
        
    Returns:
        bytes: The decrypted plaintext.
        
    Raises:
        InvalidTag: If decryption fails/auth fails.
    """
    if len(data) < 12 + 16: # Nonce (12) + Min Ciphertext/Tag
        raise ValueError("Data too short to be valid AES-GCM ciphertext.")
        
    nonce = data[:12]
    ciphertext = data[12:]
    
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

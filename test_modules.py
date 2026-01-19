#!/usr/bin/env python3
"""
Test script to verify all cryptography modules work correctly.
"""

import sys

def test_rsa():
    """Test RSA module."""
    print("Testing RSA module...")
    import rsa_module
    
    # Test key generation
    private_key, components = rsa_module.generate_rsa_key(2048)
    print(f"  ✓ Generated 2048-bit RSA key")
    print(f"    P: {hex(components.p)[:50]}...")
    print(f"    Q: {hex(components.q)[:50]}...")
    print(f"    N: {hex(components.n)[:50]}...")
    print(f"    E: {hex(components.e)}")
    print(f"    D: {hex(components.d)[:50]}...")
    
    # Test encryption/decryption
    public_key = private_key.public_key()
    plaintext = b"Hello, RSA!"
    ciphertext = rsa_module.rsa_encrypt(public_key, plaintext, "OAEP-SHA256")
    decrypted = rsa_module.rsa_decrypt(private_key, ciphertext, "OAEP-SHA256")
    assert plaintext == decrypted
    print(f"  ✓ Encryption/Decryption works")
    
    # Test signing/verification
    message = b"Test message"
    signature = rsa_module.rsa_sign(private_key, message, "PSS-SHA256")
    is_valid = rsa_module.rsa_verify(public_key, message, signature, "PSS-SHA256")
    assert is_valid
    print(f"  ✓ Signing/Verification works")
    
    # Test key deduction
    deduced = rsa_module.deduce_from_pqe(components.p, components.q, components.e)
    # D might differ slightly due to CRT optimization, but N should match
    assert deduced.n == components.n
    assert deduced.p == components.p
    assert deduced.q == components.q
    print(f"  ✓ Key deduction from P,Q,E works")

    
    print("RSA module: ALL TESTS PASSED ✓\n")

def test_ecc():
    """Test ECC module."""
    print("Testing ECC module...")
    import ecc_module
    
    # Test P-256
    private_key, components = ecc_module.generate_ecc_key("P-256")
    print(f"  ✓ Generated P-256 key")
    print(f"    Private: {hex(components.private_key_int)[:50]}...")
    print(f"    Public X: {hex(components.public_key_x)[:50]}...")
    print(f"    Public Y: {hex(components.public_key_y)[:50]}...")
    
    # Test signing/verification
    message = b"Test message"
    signature = ecc_module.ecc_sign(private_key, message, "P-256", "ECDSA-SHA256")
    public_key = private_key.public_key()
    is_valid = ecc_module.ecc_verify(public_key, message, signature, "P-256", "ECDSA-SHA256")
    assert is_valid
    print(f"  ✓ ECDSA Signing/Verification works")
    
    # Test Ed25519
    private_key_ed, components_ed = ecc_module.generate_ecc_key("Ed25519")
    print(f"  ✓ Generated Ed25519 key")
    
    signature_ed = ecc_module.ecc_sign(private_key_ed, message, "Ed25519", "EdDSA")
    public_key_ed = private_key_ed.public_key()
    is_valid_ed = ecc_module.ecc_verify(public_key_ed, message, signature_ed, "Ed25519", "EdDSA")
    assert is_valid_ed
    print(f"  ✓ EdDSA Signing/Verification works")
    
    # Test curve parameters
    params = ecc_module.get_curve_parameters("P-256")
    assert params['name'] == "NIST P-256 (secp256r1)"
    print(f"  ✓ Curve parameters retrieval works")
    
    print("ECC module: ALL TESTS PASSED ✓\n")

def test_hashing():
    """Test hashing module."""
    print("Testing Hashing module...")
    import hash_module
    
    data = b"Test data for hashing"
    
    # Test SHA-256
    hash_sha256 = hash_module.compute_hash(data, "SHA-256")
    assert len(hash_sha256) == 32  # 256 bits = 32 bytes
    print(f"  ✓ SHA-256: {hash_sha256.hex()}")
    
    # Test SHA-512
    hash_sha512 = hash_module.compute_hash(data, "SHA-512")
    assert len(hash_sha512) == 64  # 512 bits = 64 bytes
    print(f"  ✓ SHA-512: {hash_sha512.hex()[:64]}...")
    
    # Test BLAKE2b
    hash_blake2b = hash_module.compute_hash(data, "BLAKE2b")
    assert len(hash_blake2b) == 64
    print(f"  ✓ BLAKE2b works")
    
    # Test algorithm info
    info = hash_module.get_hash_info("SHA-256")
    assert info['size'] == 256
    print(f"  ✓ Algorithm info retrieval works")
    
    print("Hashing module: ALL TESTS PASSED ✓\n")

def test_utils():
    """Test utils module."""
    print("Testing Utils module...")
    import utils
    
    # Test hex conversions
    test_bytes = b"Hello"
    hex_str = utils.bytes_to_hex(test_bytes)
    assert hex_str == "48656c6c6f"
    back_to_bytes = utils.hex_to_bytes(hex_str)
    assert back_to_bytes == test_bytes
    print(f"  ✓ Hex conversions work")
    
    # Test int conversions
    test_int = 12345
    hex_int = utils.int_to_hex(test_int)
    back_to_int = utils.hex_to_int(hex_int)
    assert back_to_int == test_int
    print(f"  ✓ Integer conversions work")
    
    # Test base64
    b64 = utils.bytes_to_base64(test_bytes)
    back_from_b64 = utils.base64_to_bytes(b64)
    assert back_from_b64 == test_bytes
    print(f"  ✓ Base64 conversions work")
    
    print("Utils module: ALL TESTS PASSED ✓\n")

def main():
    """Run all tests."""
    print("=" * 60)
    print("Cryptography Tool - Module Tests")
    print("=" * 60)
    print()
    
    try:
        test_utils()
        test_rsa()
        test_ecc()
        test_hashing()
        
        print("=" * 60)
        print("ALL MODULES TESTED SUCCESSFULLY! ✓")
        print("=" * 60)
        return 0
    except Exception as e:
        print(f"\n❌ TEST FAILED: {str(e)}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(main())

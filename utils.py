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
Utility functions for the cryptography tool.
Handles format conversions, file I/O, and validation.
"""

import binascii
import base64
import re
from typing import Union, Tuple


def hex_to_bytes(hex_string: str) -> bytes:
    """Convert hex string to bytes."""
    # Remove all whitespace and common prefixes
    hex_string = re.sub(r'\s+', '', hex_string).replace("0x", "").replace("\\x", "")
    try:
        return bytes.fromhex(hex_string)
    except ValueError as e:
        raise ValueError(f"Invalid hex string: {e}")


def bytes_to_hex(data: bytes, spacing: bool = False) -> str:
    """Convert bytes to hex string."""
    hex_str = data.hex()
    if spacing:
        return " ".join(hex_str[i:i+2] for i in range(0, len(hex_str), 2))
    return hex_str


def ascii_to_bytes(text: str) -> bytes:
    """Convert ASCII text to bytes."""
    return text.encode('utf-8')


def bytes_to_ascii(data: bytes) -> str:
    """Convert bytes to ASCII text."""
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        # If not valid UTF-8, return hex representation
        return f"[Non-UTF8 data: {bytes_to_hex(data)}]"


def base64_to_bytes(b64_string: str) -> bytes:
    """Convert base64 string to bytes."""
    try:
        return base64.b64decode(b64_string)
    except Exception as e:
        raise ValueError(f"Invalid base64 string: {e}")


def bytes_to_base64(data: bytes) -> str:
    """Convert bytes to base64 string."""
    return base64.b64encode(data).decode('ascii')


def int_to_hex(number: int) -> str:
    """Convert integer to hex string."""
    hex_str = hex(number)[2:]  # Remove '0x' prefix
    # Ensure even length
    if len(hex_str) % 2:
        hex_str = '0' + hex_str
    return hex_str


def hex_to_int(hex_string: str) -> int:
    """Convert hex string to integer."""
    hex_string = re.sub(r'\s+', '', hex_string).replace("0x", "")
    return int(hex_string, 16)


def read_file_bytes(filepath: str) -> bytes:
    """Read file and return bytes."""
    with open(filepath, 'rb') as f:
        return f.read()


def write_file_bytes(filepath: str, data: bytes):
    """Write bytes to file."""
    with open(filepath, 'wb') as f:
        f.write(data)


def read_file_text(filepath: str) -> str:
    """Read file and return text."""
    with open(filepath, 'r', encoding='utf-8') as f:
        return f.read()


def write_file_text(filepath: str, text: str):
    """Write text to file."""
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(text)


def format_hex_display(hex_string: str, bytes_per_line: int = 32) -> str:
    """Format hex string for display with line breaks."""
    # Remove existing whitespace
    hex_string = re.sub(r'\s+', '', hex_string)
    # Add spaces between bytes
    spaced = " ".join(hex_string[i:i+2] for i in range(0, len(hex_string), 2))
    # Add line breaks
    bytes_list = spaced.split(" ")
    lines = []
    for i in range(0, len(bytes_list), bytes_per_line):
        lines.append(" ".join(bytes_list[i:i+bytes_per_line]))
    return "\n".join(lines)


def validate_hex_string(hex_string: str) -> Tuple[bool, str]:
    """Validate hex string format."""
    hex_string = re.sub(r'\s+', '', hex_string).replace("0x", "").replace("\\x", "")
    if not hex_string:
        return False, "Empty hex string"
    if len(hex_string) % 2 != 0:
        return False, "Hex string must have even length"
    try:
        bytes.fromhex(hex_string)
        return True, "Valid"
    except ValueError:
        return False, "Invalid hex characters"


def safe_int_conversion(value: str, base: int = 10) -> Union[int, None]:
    """Safely convert string to int."""
    try:
        return int(value, base)
    except (ValueError, TypeError):
        return None

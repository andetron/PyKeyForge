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
Cryptography Tool - Main Application
A comprehensive GUI tool for RSA, ECC, and hashing operations.
"""

import tkinter as tk
from tkinter import ttk
import sys

# Import GUI tabs
from gui_rsa_keys import RSAKeysTab
from gui_rsa_operations import RSAOperationsTab
from gui_ecc_keys import ECCKeysTab
from gui_ecc_operations import ECCOperationsTab
from gui_aes import AESTab
from gui_hashing import HashingTab


class KeyManager:
    """Manages shared keys between tabs."""
    def __init__(self):
        self.rsa_key = None       # Current RSA Private Key
        self.rsa_pub_key = None   # Current RSA Public Key
        self.ecc_key = None       # Current ECC Private Key
        self.ecc_pub_key = None   # Current ECC Public Key
        self.ecc_curve = None     # Current ECC Curve Name
        self.aes_key = None       # Current AES Key (bytes)

class CryptoToolApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Cryptography Tool")
        self.root.geometry("1100x850")  # Increased size for unified tabs
        
        # Shared state
        self.key_manager = KeyManager()
        
        # Set minimum window size
        self.root.minsize(900, 700)
        
        # Create main UI
        self.create_ui()
    
    def create_ui(self):
        # Title
        title_frame = ttk.Frame(self.root)
        title_frame.pack(fill='x', padx=10, pady=10)
        
        title_label = ttk.Label(title_frame, text="PyKeyForge", 
                               font=('TkDefaultFont', 16, 'bold'))
        title_label.pack()
        
        subtitle_label = ttk.Label(title_frame, 
                                   text="RSA, ECC, AES, and Hashing Tool",
                                   font=('TkDefaultFont', 10))
        subtitle_label.pack()
        
        # Create notebook for main tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=5)
        
        # RSA Keys tab
        rsa_keys_frame = ttk.Frame(self.notebook)
        self.notebook.add(rsa_keys_frame, text="RSA Keys")
        self.rsa_keys_tab = RSAKeysTab(rsa_keys_frame, self.key_manager)
        
        # RSA Operations tab
        rsa_ops_frame = ttk.Frame(self.notebook)
        self.notebook.add(rsa_ops_frame, text="RSA Encrypt/Sign")
        self.rsa_ops_tab = RSAOperationsTab(rsa_ops_frame, self.key_manager)
        
        # ECC Keys tab
        ecc_keys_frame = ttk.Frame(self.notebook)
        self.notebook.add(ecc_keys_frame, text="ECC Keys")
        self.ecc_keys_tab = ECCKeysTab(ecc_keys_frame, self.key_manager)
        
        # ECC Operations tab
        ecc_ops_frame = ttk.Frame(self.notebook)
        self.notebook.add(ecc_ops_frame, text="ECC Sign/Verify")
        self.ecc_ops_tab = ECCOperationsTab(ecc_ops_frame, self.key_manager)
        
        # AES Tab
        aes_frame = ttk.Frame(self.notebook)
        self.notebook.add(aes_frame, text="AES (Symmetric)")
        self.aes_tab = AESTab(aes_frame, self.key_manager)
        
        # Hashing tab
        hash_frame = ttk.Frame(self.notebook)
        self.notebook.add(hash_frame, text="Hashing")
        self.hash_tab = HashingTab(hash_frame)
        
        # Status bar
        self.status_bar = ttk.Label(self.root, text="Ready", relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Footer
        footer_frame = ttk.Frame(self.root)
        footer_frame.pack(side=tk.BOTTOM, fill='x', padx=10, pady=5)
        
        footer_label = ttk.Label(footer_frame, 
                                text="⚠️ For educational and testing purposes only",
                                font=('TkDefaultFont', 8, 'italic'))
        footer_label.pack()


def main():
    """Main entry point for the application."""
    root = tk.Tk()
    app = CryptoToolApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

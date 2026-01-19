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
GUI for Hashing tab.
Handles hash computation for various algorithms.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import hash_module
import utils

class HashingTab:
    def __init__(self, parent):
        self.parent = parent
        self.last_hash_bytes = None
        self.create_widgets()
        
    def create_widgets(self):
        # Algorithm Selection
        algo_frame = ttk.LabelFrame(self.parent, text="Algorithm", padding=10)
        algo_frame.pack(fill='x', padx=10, pady=5)
        
        self.hash_algo = tk.StringVar(value="SHA-256")
        
        # Grid layout for radio buttons
        algos = ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
                 "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE2b", "BLAKE2s"]
        
        for i, algo in enumerate(algos):
            ttk.Radiobutton(algo_frame, text=algo, variable=self.hash_algo, 
                          value=algo).grid(row=i//4, column=i%4, sticky='w', padx=5, pady=2)

        # Input
        input_frame = ttk.LabelFrame(self.parent, text="Input Data", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        # Format
        fmt_frame = ttk.Frame(input_frame)
        fmt_frame.pack(fill='x', pady=2)
        ttk.Label(fmt_frame, text="Input Format:").pack(side='left')
        self.input_format = tk.StringVar(value="ASCII")
        ttk.Radiobutton(fmt_frame, text="ASCII Text", variable=self.input_format, value="ASCII").pack(side='left', padx=5)
        ttk.Radiobutton(fmt_frame, text="Hex String", variable=self.input_format, value="Hex").pack(side='left', padx=5)
        
        ttk.Button(fmt_frame, text="Load from File", command=self.load_file).pack(side='right')

        self.input_text = scrolledtext.ScrolledText(input_frame, height=5)
        self.input_text.pack(fill='x', pady=5)
        
        # Action
        ttk.Button(self.parent, text="Compute Hash", command=self.compute_hash).pack(fill='x', padx=10, pady=5)
        
        # Output
        output_frame = ttk.LabelFrame(self.parent, text="Hash Output", padding=10)
        output_frame.pack(fill='x', padx=10, pady=5)
        
        # Format
        out_fmt_frame = ttk.Frame(output_frame)
        out_fmt_frame.pack(fill='x', pady=2)
        ttk.Label(out_fmt_frame, text="Output Format:").pack(side='left')
        self.output_format = tk.StringVar(value="Hex")
        ttk.Radiobutton(out_fmt_frame, text="Hex", variable=self.output_format, value="Hex", 
                      command=self.update_output_display).pack(side='left', padx=5)
        ttk.Radiobutton(out_fmt_frame, text="Base64", variable=self.output_format, value="Base64",
                      command=self.update_output_display).pack(side='left', padx=5)
        
        ttk.Button(out_fmt_frame, text="Copy to Clipboard", command=self.copy_to_clipboard).pack(side='right')

        self.output_text = scrolledtext.ScrolledText(output_frame, height=4)
        self.output_text.pack(fill='x', pady=5)
        
        self.hash_length_label = ttk.Label(output_frame, text="Length: -")
        self.hash_length_label.pack(anchor='w')

        # Status Bar
        self.status = tk.StringVar(value="Ready")
        ttk.Label(self.parent, textvariable=self.status, relief=tk.SUNKEN, anchor='w').pack(side='bottom', fill='x', padx=10, pady=2)

    def set_status(self, msg, is_error=False):
        prefix = "❌ " if is_error else "✓ "
        self.status.set(prefix + msg)

    def load_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
            # For hitting generic file hash, we might want to read bytes
            # But the UI assumes text input box usually.
            # Let's read as bytes, convert to Hex, put in box, set format to Hex
            data = utils.read_file_bytes(filename)
            self.input_text.delete('1.0', tk.END)
            self.input_text.insert('1.0', utils.bytes_to_hex(data))
            self.input_format.set("Hex")
            self.set_status(f"Loaded file {filename} as Hex.")
        except Exception as e:
            self.set_status(f"Error loading file: {str(e)}", True)

    def compute_hash(self):
        try:
            input_data = self.input_text.get('1.0', tk.END).strip()
            if not input_data:
                self.set_status("No input data!", True)
                return
            
            # Convert input to bytes
            if self.input_format.get() == "ASCII":
                data = utils.ascii_to_bytes(input_data)
            else:
                data = utils.hex_to_bytes(input_data)
            
            # Compute hash
            algorithm = self.hash_algo.get()
            hash_bytes = hash_module.compute_hash(data, algorithm)
            self.last_hash_bytes = hash_bytes
            
            self.update_output_display()
            self.set_status(f"Computed {algorithm} hash.")
            
        except Exception as e:
            self.set_status(f"Computation failed: {str(e)}", True)

    def update_output_display(self):
        if not self.last_hash_bytes: return
        
        self.output_text.delete('1.0', tk.END)
        if self.output_format.get() == "Hex":
            self.output_text.insert('1.0', utils.bytes_to_hex(self.last_hash_bytes))
        else:
            self.output_text.insert('1.0', utils.bytes_to_base64(self.last_hash_bytes))
            
        # Update hash length
        bit_length = len(self.last_hash_bytes) * 8
        byte_length = len(self.last_hash_bytes)
        self.hash_length_label.config(text=f"{bit_length} bits ({byte_length} bytes)")

    def copy_to_clipboard(self):
        text = self.output_text.get('1.0', tk.END).strip()
        if text:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(text)
            self.set_status("Copied to clipboard.")

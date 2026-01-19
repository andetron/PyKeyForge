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
GUI for AES Tab.
Handles AES key generation and GCM encryption/decryption operations.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog
import aes_module
import utils
import binascii

class AESTab:
    def __init__(self, parent, key_manager):
        self.parent = parent
        self.key_manager = key_manager
        
        # Add AES storage to key manager dynamically if not present
        if not hasattr(self.key_manager, 'aes_key'):
             self.key_manager.aes_key = None
             
        self.create_widgets()
        
    def create_widgets(self):
        # Two main frames: Key Management and Operations
        
        # --- Key Management ---
        key_frame = ttk.LabelFrame(self.parent, text="AES Key Management", padding=10)
        key_frame.pack(fill='x', padx=5, pady=5)
        
        # Controls
        kf_ctrl = ttk.Frame(key_frame)
        kf_ctrl.pack(fill='x', pady=5)
        
        ttk.Label(kf_ctrl, text="Key Size:").pack(side='left')
        self.key_size_var = tk.StringVar(value="256")
        ttk.Combobox(kf_ctrl, textvariable=self.key_size_var, 
                     values=["128", "192", "256"], state='readonly', width=5).pack(side='left', padx=5)
        
        ttk.Button(kf_ctrl, text="Generate New Key", command=self.do_generate).pack(side='left', padx=5)
        ttk.Button(kf_ctrl, text="Load Key (Hex/Bin)", command=self.load_key_file).pack(side='left', padx=5)

        # Key Display
        ttk.Label(key_frame, text="Current Key (Hex):").pack(anchor='w')
        self.key_display = ttk.Entry(key_frame)
        self.key_display.pack(fill='x', pady=2)
        
        ttk.Button(key_frame, text="Set Key from Text Box", command=self.set_key_from_box).pack(anchor='e', pady=2)
        
        # --- Operations ---
        ops_frame = ttk.LabelFrame(self.parent, text="AES-GCM Operations", padding=10)
        ops_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Mode
        mode_frame = ttk.Frame(ops_frame)
        mode_frame.pack(fill='x', pady=5)
        self.op_mode = tk.StringVar(value="Encrypt")
        ttk.Radiobutton(mode_frame, text="Encrypt", variable=self.op_mode, value="Encrypt", command=self.update_ui_labels).pack(side='left', padx=10)
        ttk.Radiobutton(mode_frame, text="Decrypt", variable=self.op_mode, value="Decrypt", command=self.update_ui_labels).pack(side='left', padx=10)
        
        # Input
        in_frame = ttk.LabelFrame(ops_frame, text="Input Data", padding=5)
        in_frame.pack(fill='both', expand=True, pady=5)
        
        fmt_in = ttk.Frame(in_frame)
        fmt_in.pack(fill='x')
        ttk.Label(fmt_in, text="Format:").pack(side='left')
        self.in_fmt = tk.StringVar(value="ASCII")
        ttk.Radiobutton(fmt_in, text="ASCII", variable=self.in_fmt, value="ASCII").pack(side='left')
        ttk.Radiobutton(fmt_in, text="Hex", variable=self.in_fmt, value="Hex").pack(side='left')
        
        ttk.Button(fmt_in, text="Load File", command=self.load_input_file).pack(side='right')
        
        self.input_text = scrolledtext.ScrolledText(in_frame, height=5)
        self.input_text.pack(fill='both', expand=True)
        
        # Action
        ttk.Button(ops_frame, text="Execute Process", command=self.do_process).pack(fill='x', pady=5)
        
        # Output
        out_frame = ttk.LabelFrame(ops_frame, text="Output Data", padding=5)
        out_frame.pack(fill='both', expand=True, pady=5)
        
        fmt_out = ttk.Frame(out_frame)
        fmt_out.pack(fill='x')
        ttk.Label(fmt_out, text="Display as:").pack(side='left')
        self.out_fmt = tk.StringVar(value="Hex")
        ttk.Radiobutton(fmt_out, text="Hex", variable=self.out_fmt, value="Hex").pack(side='left')
        ttk.Radiobutton(fmt_out, text="Base64", variable=self.out_fmt, value="Base64").pack(side='left')
        
        ttk.Button(fmt_out, text="Save Output to File", command=self.save_output_file).pack(side='right')
        
        self.output_text = scrolledtext.ScrolledText(out_frame, height=5)
        self.output_text.pack(fill='both', expand=True)
        
        # Status
        self.status = tk.StringVar(value="Ready")
        ttk.Label(self.parent, textvariable=self.status, relief=tk.SUNKEN, anchor='w').pack(side='bottom', fill='x')

    def set_status(self, msg, is_error=False):
        prefix = "❌ " if is_error else "✓ "
        self.status.set(prefix + msg)

    def update_ui_labels(self):
        # Update labels or hints if needed based on mode
        pass

    def do_generate(self):
        try:
            size = int(self.key_size_var.get())
            key = aes_module.generate_aes_key(size)
            self.key_manager.aes_key = key
            
            self.key_display.delete(0, tk.END)
            self.key_display.insert(0, utils.bytes_to_hex(key))
            self.set_status(f"Generated {size}-bit AES key.")
        except Exception as e:
            self.set_status(str(e), True)

    def set_key_from_box(self):
        try:
            hex_str = self.key_display.get()
            key = utils.hex_to_bytes(hex_str)
            if len(key) not in [16, 24, 32]:
                 self.set_status(f"Invalid key length: {len(key)*8} bits. Must be 128/192/256.", True)
                 return
            self.key_manager.aes_key = key
            self.set_status("AES key updated from text box.")
        except Exception as e:
            self.set_status(f"Invalid Hex Key: {str(e)}", True)

    def load_key_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
             # Try reading raw bytes
             data = utils.read_file_bytes(filename)
             if len(data) in [16, 24, 32]:
                 self.key_manager.aes_key = data
                 self.key_display.delete(0, tk.END)
                 self.key_display.insert(0, utils.bytes_to_hex(data))
                 self.set_status("Loaded binary key.")
                 return
             
             # Try hex text
             try:
                 txt = data.decode('utf-8').strip()
                 key = utils.hex_to_bytes(txt)
                 if len(key) in [16, 24, 32]:
                     self.key_manager.aes_key = key
                     self.key_display.delete(0, tk.END)
                     self.key_display.insert(0, utils.bytes_to_hex(key))
                     self.set_status("Loaded hex text key.")
                     return
             except: pass
             
             self.set_status("File does not contain valid 16/24/32 byte key.", True)
        except Exception as e:
            self.set_status(f"Load Error: {str(e)}", True)

    def load_input_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
            data = utils.read_file_bytes(filename)
            # Just insert as hex to avoid encoding issues with binary files
            self.input_text.delete('1.0', tk.END)
            self.input_text.insert('1.0', utils.bytes_to_hex(data))
            self.in_fmt.set("Hex")
            self.set_status(f"Loaded {len(data)} bytes as Hex.")
        except Exception as e:
            self.set_status(f"Load Error: {str(e)}", True)

    def save_output_file(self):
        filename = filedialog.asksaveasfilename()
        if not filename: return
        try:
            txt = self.output_text.get('1.0', tk.END).strip()
            if self.out_fmt.get() == "Hex":
                data = utils.hex_to_bytes(txt)
            else:
                data = utils.base64_to_bytes(txt)
            
            utils.write_file_bytes(filename, data)
            self.set_status(f"Saved {len(data)} bytes to file.")
        except Exception as e:
            self.set_status(f"Save Error: {str(e)}", True)

    def do_process(self):
        if not self.key_manager.aes_key:
            self.set_status("No Key Set! Generate or Load a key first.", True)
            return

        try:
            raw_in = self.input_text.get('1.0', tk.END).strip()
            if not raw_in: return
            
            if self.in_fmt.get() == "ASCII":
                data = utils.ascii_to_bytes(raw_in)
            else:
                data = utils.hex_to_bytes(raw_in)
            
            mode = self.op_mode.get()
            
            if mode == "Encrypt":
                res = aes_module.aes_encrypt(self.key_manager.aes_key, data)
                self.set_status("Encryption Successful (GCM).")
            else:
                # Decrypt
                res = aes_module.aes_decrypt(self.key_manager.aes_key, data)
                self.set_status("Decryption Successful.")
            
            self.output_text.delete('1.0', tk.END)
            if self.out_fmt.get() == "Hex":
                self.output_text.insert('1.0', utils.bytes_to_hex(res))
            else:
                self.output_text.insert('1.0', utils.bytes_to_base64(res))
                
        except Exception as e:
            self.set_status(f"Operation Error: {str(e)}", True)

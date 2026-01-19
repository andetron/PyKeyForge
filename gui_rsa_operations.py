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
GUI for RSA Operations tab.
Handles encryption/decryption and signing/verification.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog
import rsa_module
import utils

class RSAOperationsTab:
    def __init__(self, parent, key_manager):
        self.parent = parent
        self.key_manager = key_manager
        
        # Local key references (can be different from shared if loaded locally)
        self.private_key = None
        self.public_key = None
        
        self.create_widgets()
    
    def create_widgets(self):
        # Notebook for Operations (Encrypt/Decrypt vs Sign/Verify)
        self.notebook = ttk.Notebook(self.parent)
        self.notebook.pack(fill='both', expand=True, padx=5, pady=5)
        
        # 1. Encryption Tab
        enc_frame = ttk.Frame(self.notebook)
        self.notebook.add(enc_frame, text="Encrypt / Decrypt")
        self.create_encryption_ui(enc_frame)
        
        # 2. Signature Tab
        sig_frame = ttk.Frame(self.notebook)
        self.notebook.add(sig_frame, text="Sign / Verify")
        self.create_signature_ui(sig_frame)

        # Status Bar
        self.status_var = tk.StringVar(value="Ready")
        status_label = ttk.Label(self.parent, textvariable=self.status_var, relief=tk.SUNKEN, anchor='w')
        status_label.pack(side='bottom', fill='x', padx=5, pady=2)

    def set_status(self, msg, is_error=False):
        # Ideally red text for error, but standard label for now
        prefix = "❌ " if is_error else "✓ "
        self.status_var.set(prefix + msg)

    # --- ENCRYPTION UI ---
    def create_encryption_ui(self, parent):
        # Key Management
        key_frame = ttk.LabelFrame(parent, text="Keys", padding=5)
        key_frame.pack(fill='x', padx=5, pady=5)
        
        btn_frame = ttk.Frame(key_frame)
        btn_frame.pack(fill='x')
        
        ttk.Button(btn_frame, text="Use Generated/Shared Keys", 
                  command=self.load_shared_keys).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Private Key (PEM/DER)", 
                  command=self.load_private_key_file).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Public Key (PEM/DER)", 
                  command=self.load_public_key_file).pack(side='left', padx=5)

        self.key_status_label = ttk.Label(key_frame, text="No keys loaded", foreground="gray")
        self.key_status_label.pack(anchor='w', padx=5, pady=2)
        
        # Input
        input_frame = ttk.LabelFrame(parent, text="Input Data", padding=5)
        input_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Format selection
        fmt_frame = ttk.Frame(input_frame)
        fmt_frame.pack(fill='x')
        ttk.Label(fmt_frame, text="Format:").pack(side='left')
        self.enc_input_fmt = tk.StringVar(value="ASCII")
        ttk.Radiobutton(fmt_frame, text="ASCII", variable=self.enc_input_fmt, value="ASCII").pack(side='left')
        ttk.Radiobutton(fmt_frame, text="Hex", variable=self.enc_input_fmt, value="Hex").pack(side='left')
        
        ttk.Button(fmt_frame, text="Load File", command=lambda: self.load_data_file(self.enc_input, self.enc_input_fmt)).pack(side='right', padx=5)
        
        self.enc_input = scrolledtext.ScrolledText(input_frame, height=5)
        self.enc_input.pack(fill='both', expand=True)
        
        # Algorithm
        algo_frame = ttk.Frame(parent)
        algo_frame.pack(fill='x', padx=5)
        ttk.Label(algo_frame, text="Algorithm:").pack(side='left')
        self.enc_algo = tk.StringVar(value="OAEP-SHA256")
        ttk.Combobox(algo_frame, textvariable=self.enc_algo, 
                     values=["OAEP-SHA256", "OAEP-SHA512", "OAEP-SHA1", "PKCS1v15"], 
                     state='readonly').pack(side='left', padx=5)
        
        # Actions
        act_frame = ttk.Frame(parent)
        act_frame.pack(fill='x', padx=5, pady=5)
        ttk.Button(act_frame, text="Encrypt (needs Public Key)", command=self.do_encrypt).pack(side='left', fill='x', expand=True, padx=2)
        ttk.Button(act_frame, text="Decrypt (needs Private Key)", command=self.do_decrypt).pack(side='left', fill='x', expand=True, padx=2)
        
        # Output
        out_frame = ttk.LabelFrame(parent, text="Output Data", padding=5)
        out_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        fmt_frame2 = ttk.Frame(out_frame)
        fmt_frame2.pack(fill='x')
        ttk.Label(fmt_frame2, text="Format:").pack(side='left')
        self.enc_output_fmt = tk.StringVar(value="Hex")
        ttk.Radiobutton(fmt_frame2, text="Hex", variable=self.enc_output_fmt, value="Hex").pack(side='left')
        ttk.Radiobutton(fmt_frame2, text="Base64", variable=self.enc_output_fmt, value="Base64").pack(side='left')
        ttk.Radiobutton(fmt_frame2, text="ASCII", variable=self.enc_output_fmt, value="ASCII").pack(side='left')
        
        ttk.Button(fmt_frame2, text="Save File", command=lambda: self.save_data_file(self.enc_output, self.enc_output_fmt)).pack(side='right', padx=5)
        
        self.enc_output = scrolledtext.ScrolledText(out_frame, height=5)
        self.enc_output.pack(fill='both', expand=True)

    def load_data_file(self, text_widget, fmt_var):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
            # Read bytes
            data = utils.read_file_bytes(filename)
            # Convert to selected format logic or just display as Hex?
            # User wants to load file. If it's binary, it should probably be Hex.
            # If it's text, it might be ASCII.
            
            # Simple heuristic: try utf-8, if fails, use hex
            try:
                txt = data.decode('utf-8')
                # If we decoded it, but user has "Hex" selected, we should convert to Hex string
                if fmt_var.get() == "Hex":
                     text_widget.delete('1.0', tk.END)
                     text_widget.insert('1.0', utils.bytes_to_hex(data))
                else: 
                     text_widget.delete('1.0', tk.END)
                     text_widget.insert('1.0', txt)
                     fmt_var.set("ASCII") # Auto-switch?
            except UnicodeDecodeError:
                # Binary data
                text_widget.delete('1.0', tk.END)
                text_widget.insert('1.0', utils.bytes_to_hex(data))
                fmt_var.set("Hex")
            
            self.set_status(f"Loaded file {filename}")
        except Exception as e:
            self.set_status(f"Error loading file: {str(e)}", True)

    def save_data_file(self, text_widget, fmt_var):
        filename = filedialog.asksaveasfilename()
        if not filename: return
        try:
            txt = text_widget.get('1.0', tk.END).strip()
            if not txt: return
            
            fmt = fmt_var.get()
            if fmt == "Hex":
                data = utils.hex_to_bytes(txt)
            elif fmt == "Base64":
                data = utils.base64_to_bytes(txt)
            else: # ASCII
                data = utils.ascii_to_bytes(txt)
                
            utils.write_file_bytes(filename, data)
            self.set_status(f"Saved to {filename}")
        except Exception as e:
            self.set_status(f"Error saving file: {str(e)}", True)

    # --- SIGNATURE UI ---
    def create_signature_ui(self, parent):
        # Key Management (Replicated or shared widgets? Separate is simpler for logic)
        key_frame = ttk.LabelFrame(parent, text="Keys", padding=5)
        key_frame.pack(fill='x', padx=5, pady=5)
        
        btn_frame = ttk.Frame(key_frame)
        btn_frame.pack(fill='x')
        
        ttk.Button(btn_frame, text="Use Generated/Shared Keys", 
                  command=self.load_shared_keys).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Private Key", 
                  command=self.load_private_key_file).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Public Key", 
                  command=self.load_public_key_file).pack(side='left', padx=5)
        
        self.sig_key_status_label = ttk.Label(key_frame, text="No keys loaded", foreground="gray")
        self.sig_key_status_label.pack(anchor='w', padx=5, pady=2)
        
        # Message
        msg_frame = ttk.LabelFrame(parent, text="Message to Sign/Verify", padding=5)
        msg_frame.pack(fill='both', expand=True, padx=5, pady=5)
        self.sig_input = scrolledtext.ScrolledText(msg_frame, height=5)
        self.sig_input.pack(fill='both', expand=True)
        
        # Algorithm
        algo_frame = ttk.Frame(parent)
        algo_frame.pack(fill='x', padx=5)
        ttk.Label(algo_frame, text="Algorithm:").pack(side='left')
        self.sig_algo = tk.StringVar(value="PSS-SHA256")
        ttk.Combobox(algo_frame, textvariable=self.sig_algo, 
                     values=["PSS-SHA256", "PSS-SHA512", "PKCS1v15-SHA256", "PKCS1v15-SHA512"], 
                     state='readonly').pack(side='left', padx=5)
        
        # Actions
        act_frame = ttk.Frame(parent)
        act_frame.pack(fill='x', padx=5, pady=5)
        ttk.Button(act_frame, text="Sign Message", command=self.do_sign).pack(side='left', fill='x', expand=True, padx=2)
        ttk.Button(act_frame, text="Verify Signature", command=self.do_verify).pack(side='left', fill='x', expand=True, padx=2)
        
        # Signature Input/Output
        sig_io_frame = ttk.LabelFrame(parent, text="Signature Data", padding=5)
        sig_io_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        self.sig_output = scrolledtext.ScrolledText(sig_io_frame, height=4)
        self.sig_output.pack(fill='both', expand=True)
        
    # --- LOGIC ---
    
    def update_key_labels(self):
        status = []
        if self.private_key: status.append("Private Key: Loaded")
        if self.public_key: status.append("Public Key: Loaded")
        
        txt = " | ".join(status) if status else "No keys loaded"
        
        # Update both labels
        color = "green" if status else "gray"
        self.key_status_label.config(text=txt, foreground=color)
        self.sig_key_status_label.config(text=txt, foreground=color)

    def load_shared_keys(self):
        if self.key_manager.rsa_key:
            self.private_key = self.key_manager.rsa_key
            self.public_key = self.private_key.public_key()
            self.set_status("Loaded Private & Public key from Shared Manager.")
        elif self.key_manager.rsa_pub_key:
            self.private_key = None
            self.public_key = self.key_manager.rsa_pub_key
            self.set_status("Loaded Public key from Shared Manager.")
        else:
            self.set_status("No shared keys found in Keys tab.", True)
        self.update_key_labels()

    def load_private_key_file(self):
        filename = filedialog.askopenfilename(filetypes=[("Keys", "*.pem *.der"), ("All", "*.*")])
        if not filename: return
        
        try:
            # Try PEM then DER
            try:
                data = utils.read_file_text(filename)
                self.private_key = rsa_module.load_private_key_from_pem(data)
            except:
                data = utils.read_file_bytes(filename)
                self.private_key = rsa_module.load_private_key_from_der(data)
            
            # Auto-deduce public
            self.public_key = self.private_key.public_key()
            self.update_key_labels()
            self.set_status("Loaded Private Key and deduced Public Key.")
        except Exception as e:
            self.set_status(f"Failed to load private key: {str(e)}", True)

    def load_public_key_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        # Logic similar to above...
        try:
             try:
                 data = utils.read_file_text(filename)
                 self.public_key = rsa_module.load_public_key_from_pem(data)
             except:
                 data = utils.read_file_bytes(filename)
                 self.public_key = rsa_module.load_public_key_from_der(data)
             
             # If we load a public key explicitly, do we keep the private key?
             # User might be switching context. Let's keep private if it matches, else clear?
             # Safer: just set public.
             self.update_key_labels()
             self.set_status("Loaded Public Key.")
        except Exception as e:
             self.set_status(f"Failed to load public key: {str(e)}", True)

    def do_encrypt(self):
        if not self.public_key:
            self.set_status("Encryption requires a Public Key.", True)
            return
            
        try:
            inp = self.enc_input.get('1.0', tk.END).strip()
            if not inp: return
            
            data = utils.ascii_to_bytes(inp) if self.enc_input_fmt.get() == "ASCII" else utils.hex_to_bytes(inp)
            
            cipher = rsa_module.rsa_encrypt(self.public_key, data, self.enc_algo.get())
            
            self.enc_output.delete('1.0', tk.END)
            out_fmt = self.enc_output_fmt.get()
            if out_fmt == "Hex":
                self.enc_output.insert('1.0', utils.bytes_to_hex(cipher))
            elif out_fmt == "Base64":
                 self.enc_output.insert('1.0', utils.bytes_to_base64(cipher))
            else:
                 # ASCII might fail for ciphertext
                 try:
                     self.enc_output.insert('1.0', utils.bytes_to_ascii(cipher))
                 except:
                     self.enc_output.insert('1.0', "[Cannot display binary as ASCII]")
            
            self.set_status("Encryption successful.")
        except Exception as e:
            self.set_status(f"Encryption failed: {str(e)}", True)

    def do_decrypt(self):
        if not self.private_key:
            self.set_status("Decryption requires a Private Key.", True)
            return
            
        try:
            inp = self.enc_output.get('1.0', tk.END).strip()
            # If user wants to decrypt input box, maybe we should reuse that?
            # But usually flow is Input -> Output.
            # Let's assume user puts ciphertext in INPUT box if they want to decrypt external data.
            # But for testing, they might want to decrypt what they just encrypted.
            # Let's check INPUT box.
            if not inp:
                 inp = self.enc_input.get('1.0', tk.END).strip()
            
            if not inp: return
             
            # Auto-detect format? Hard. Use selected format
            # Wait, ciphertext is usually Hex/Base64.
            fmt = self.enc_input_fmt.get()
            if fmt == "ASCII":
                # User likely pasted Base64/Hex but left radio on ASCII? 
                # Or they try to decrypt raw bytes?
                data = utils.ascii_to_bytes(inp) # Likely wrong for ciphertext
            else:
                data = utils.hex_to_bytes(inp)
            
            plain = rsa_module.rsa_decrypt(self.private_key, data, self.enc_algo.get())
            
            # Display
            self.enc_output.delete('1.0', tk.END)
            # Plaintext is usually ASCII
            try:
                self.enc_output.insert('1.0', utils.bytes_to_ascii(plain))
            except:
                self.enc_output.insert('1.0', utils.bytes_to_hex(plain))
            
            self.set_status("Decryption successful.")
        except Exception as e:
            self.set_status(f"Decryption failed: {str(e)}", True)

    def do_sign(self):
        if not self.private_key:
            self.set_status("Signing requires a Private Key.", True)
            return
        
        try:
            msg = self.sig_input.get('1.0', tk.END).strip()
            data = utils.ascii_to_bytes(msg) # Sign text message usually
            
            sig = rsa_module.rsa_sign(self.private_key, data, self.sig_algo.get())
            
            self.sig_output.delete('1.0', tk.END)
            self.sig_output.insert('1.0', utils.bytes_to_hex(sig))
            self.set_status("Signed message successfully.")
            
        except Exception as e:
            self.set_status(f"Signing failed: {str(e)}", True)

    def do_verify(self):
        if not self.public_key:
            self.set_status("Verification requires a Public Key.", True)
            return
            
        try:
            msg = self.sig_input.get('1.0', tk.END).strip()
            data = utils.ascii_to_bytes(msg)
            
            sig_hex = self.sig_output.get('1.0', tk.END).strip()
            sig = utils.hex_to_bytes(sig_hex)
            
            valid = rsa_module.rsa_verify(self.public_key, data, sig, self.sig_algo.get())
            if valid:
                self.set_status("✓ Signature Valida!")
            else:
                self.set_status("❌ Signature INVALID!", True)
        
        except Exception as e:
            self.set_status(f"Verification error: {str(e)}", True)

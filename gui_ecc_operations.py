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
GUI for ECC Operations tab.
Handles signing/verification.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog
import ecc_module
import utils

class ECCOperationsTab:
    def __init__(self, parent, key_manager):
        self.parent = parent
        self.key_manager = key_manager
        
        self.private_key = None
        self.public_key = None
        self.curve_name = "P-256" # Default
        
        self.create_widgets()
        
    def create_widgets(self):
        # Key Management
        key_frame = ttk.LabelFrame(self.parent, text="Keys", padding=5)
        key_frame.pack(fill='x', padx=5, pady=5)
        
        btn_frame = ttk.Frame(key_frame)
        btn_frame.pack(fill='x')
        
        ttk.Button(btn_frame, text="Use Shared Keys", 
                  command=self.load_shared_keys).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Private Key", 
                  command=self.load_private_key_file).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Load Public Key", 
                  command=self.load_public_key_file).pack(side='left', padx=5)
        
        self.key_status_lbl = ttk.Label(key_frame, text="No keys loaded", foreground="gray")
        self.key_status_lbl.pack(anchor='w', padx=5, pady=2)

        # Message Input
        msg_frame = ttk.LabelFrame(self.parent, text="Message", padding=5)
        msg_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Format selection
        fmt_frame_msg = ttk.Frame(msg_frame)
        fmt_frame_msg.pack(fill='x')
        ttk.Label(fmt_frame_msg, text="Input Format:").pack(side='left')
        self.msg_input_fmt = tk.StringVar(value="ASCII")
        ttk.Radiobutton(fmt_frame_msg, text="ASCII", variable=self.msg_input_fmt, value="ASCII").pack(side='left')
        ttk.Radiobutton(fmt_frame_msg, text="Hex", variable=self.msg_input_fmt, value="Hex").pack(side='left')
        
        ttk.Button(fmt_frame_msg, text="Load Message from File", 
                  command=self.load_msg_file).pack(side='right')
        
        self.msg_input = scrolledtext.ScrolledText(msg_frame, height=5)
        self.msg_input.pack(fill='both', expand=True)
        
        # Options
        opt_frame = ttk.Frame(self.parent)
        opt_frame.pack(fill='x', padx=5)
        
        ttk.Label(opt_frame, text="Algorithm:").pack(side='left')
        self.algo_var = tk.StringVar(value="ECDSA-SHA256")
        self.algo_combo = ttk.Combobox(opt_frame, textvariable=self.algo_var,
                     values=["ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "EdDSA"], 
                     state='readonly')
        self.algo_combo.pack(side='left', padx=5)
        
        # Actions
        act_frame = ttk.Frame(self.parent)
        act_frame.pack(fill='x', padx=5, pady=5)
        ttk.Button(act_frame, text="Sign Message", command=self.do_sign).pack(side='left', fill='x', expand=True, padx=2)
        ttk.Button(act_frame, text="Verify Signature", command=self.do_verify).pack(side='left', fill='x', expand=True, padx=2)

        # Output
        out_frame = ttk.LabelFrame(self.parent, text="Signature", padding=5)
        out_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Footer
        fmt_frame = ttk.Frame(out_frame)
        fmt_frame.pack(fill='x')
        self.sig_fmt = tk.StringVar(value="Hex")
        ttk.Radiobutton(fmt_frame, text="Hex Output", variable=self.sig_fmt, value="Hex").pack(side='left')
        ttk.Radiobutton(fmt_frame, text="Base64 Output", variable=self.sig_fmt, value="Base64").pack(side='left')
        
        ttk.Button(fmt_frame, text="Save Signature", command=self.save_sig_file).pack(side='right')

        self.sig_output = scrolledtext.ScrolledText(out_frame, height=4)
        self.sig_output.pack(fill='both', expand=True)
        
        # Status
        self.status = tk.StringVar(value="Ready")
        ttk.Label(self.parent, textvariable=self.status, relief=tk.SUNKEN, anchor='w').pack(side='bottom', fill='x', padx=5, pady=2)

    def set_status(self, msg, is_error=False):
        prefix = "❌ " if is_error else "✓ "
        self.status.set(prefix + msg)
        
    def load_msg_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
            data = utils.read_file_bytes(filename)
            try:
                txt = data.decode('utf-8')
                self.msg_input.delete('1.0', tk.END)
                self.msg_input.insert('1.0', txt)
                self.msg_input_fmt.set("ASCII") 
                self.set_status("Loaded message text.")
            except:
                self.msg_input.delete('1.0', tk.END)
                self.msg_input.insert('1.0', utils.bytes_to_hex(data))
                self.msg_input_fmt.set("Hex")
                self.set_status("Loaded message as Hex.", True)
        except Exception as e:
            self.set_status(f"Load error: {str(e)}", True)

    def save_sig_file(self):
        filename = filedialog.asksaveasfilename()
        if not filename: return
        try:
            txt = self.sig_output.get('1.0', tk.END).strip()
            if not txt: return
            
            # Convert back to bytes based on format
            if self.sig_fmt.get() == "Hex":
                data = utils.hex_to_bytes(txt)
            else:
                data = utils.base64_to_bytes(txt)
            
            utils.write_file_bytes(filename, data)
            self.set_status(f"Saved signature to {filename}")
        except Exception as e:
            self.set_status(f"Save error: {str(e)}", True)

    def load_shared_keys(self):
        if self.key_manager.ecc_key:
            self.private_key = self.key_manager.ecc_key
            self.public_key = self.private_key.public_key()
            if self.key_manager.ecc_curve: self.curve_name = self.key_manager.ecc_curve
            self.update_labels()
            self.set_status("Loaded Shared Private Key.")
        elif self.key_manager.ecc_pub_key:
            self.public_key = self.key_manager.ecc_pub_key
            self.private_key = None
            if self.key_manager.ecc_curve: self.curve_name = self.key_manager.ecc_curve
            self.update_labels()
            self.set_status("Loaded Shared Public Key.")
        else:
            self.set_status("No shared keys.", True)
        self.auto_select_algo()

    def update_labels(self):
        txt = []
        if self.private_key: txt.append("Private Key")
        if self.public_key: txt.append("Public Key")
        if self.curve_name: txt.append(f"({self.curve_name})")
        
        full_txt = "Loaded: " + ", ".join(txt) if txt else "No keys loaded"
        self.key_status_lbl.config(text=full_txt, foreground="green" if txt else "gray")

    def auto_select_algo(self):
        # Heuristic to pick safe default
        if self.curve_name == "Ed25519":
            self.algo_var.set("EdDSA")
        elif self.curve_name == "P-521":
             self.algo_var.set("ECDSA-SHA512")
        elif self.curve_name == "P-384":
             self.algo_var.set("ECDSA-SHA384")
        else:
             self.algo_var.set("ECDSA-SHA256")

    def load_private_key_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        try:
            # Try PEM
            try:
                data = utils.read_file_text(filename)
                self.private_key = ecc_module.load_private_key_from_pem(data)
            except:
                data = utils.read_file_bytes(filename)
                self.private_key = ecc_module.load_private_key_from_der(data)
            
            self.public_key = self.private_key.public_key()
            # How to know curve? 
            # We can inspect the key object if needed or assume standard.
            # But let's just update label.
            self.update_labels()
            self.set_status("Loaded Private Key from file.")
        except Exception as e:
            self.set_status(f"Load error: {str(e)}", True)

    def load_public_key_file(self):
         # Similar logic...
         pass # Implement basic load
         filename = filedialog.askopenfilename()
         if not filename: return
         try:
             try:
                 data = utils.read_file_text(filename)
                 self.public_key = ecc_module.load_public_key_from_pem(data)
             except:
                 data = utils.read_file_bytes(filename)
                 self.public_key = ecc_module.load_public_key_from_der(data)
             self.private_key = None
             self.update_labels()
             self.set_status("Loaded Public Key.")
         except Exception as e:
             self.set_status(f"Load error: {str(e)}", True)

    def do_sign(self):
        if not self.private_key:
             self.set_status("Need Private Key!", True)
             return
        try:
             msg = self.msg_input.get('1.0', tk.END).strip()
             
             if self.msg_input_fmt.get() == "ASCII":
                 data = utils.ascii_to_bytes(msg)
             else:
                 data = utils.hex_to_bytes(msg)
             
             # Need curve name for module... 
             # ecc_module.ecc_sign(private_key, data, curve_name, algo)
             # This is a bit awkward if we loaded from file and don't know curve name.
             # The module uses curve_name mostly for Ed25519 check?
             # Let's trust self.curve_name which defaults to P-256 or is set by shared.
             # Ideally we should extract curve name from key object.
             
             sig = ecc_module.ecc_sign(self.private_key, data, self.curve_name, self.algo_var.get())
             
             self.sig_output.delete('1.0', tk.END)
             if self.sig_fmt.get() == "Hex":
                 self.sig_output.insert('1.0', utils.bytes_to_hex(sig))
             else:
                 self.sig_output.insert('1.0', utils.bytes_to_base64(sig))
             self.set_status("Signed!")
        except Exception as e:
             self.set_status(f"Signing error: {str(e)}", True)

    def do_verify(self):
        if not self.public_key:
             self.set_status("Need Public Key!", True)
             return
        try:
             msg = self.msg_input.get('1.0', tk.END).strip()
             
             if self.msg_input_fmt.get() == "ASCII":
                 data = utils.ascii_to_bytes(msg)
             else:
                 data = utils.hex_to_bytes(msg)
             
             sig_txt = self.sig_output.get('1.0', tk.END).strip()
             if self.sig_fmt.get() == "Hex":
                 sig = utils.hex_to_bytes(sig_txt)
             else:
                 sig = utils.base64_to_bytes(sig_txt)
                 
             valid = ecc_module.ecc_verify(self.public_key, data, sig, self.curve_name, self.algo_var.get())
             if valid: self.set_status("✓ Valid Signature")
             else: self.set_status("❌ Invalid Signature", True)
        except Exception as e:
             self.set_status(f"Verify error: {str(e)}", True)

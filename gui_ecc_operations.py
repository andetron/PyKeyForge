"""
GUI for ECC Operations tab.
Handles ECC signing and verification.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import ecc_module
import utils


class ECCOperationsTab:
    def __init__(self, parent):
        self.parent = parent
        self.private_key = None
        self.public_key = None
        self.curve_name = None
        
        self.create_widgets()
    
    def create_widgets(self):
        # Key loading
        key_frame = ttk.LabelFrame(self.parent, text="Load Keys", padding=10)
        key_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(key_frame, text="Load Private Key (for signing)",
                  command=lambda: self.load_key('private')).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(key_frame, text="Load Public Key (for verification)",
                  command=lambda: self.load_key('public')).grid(row=0, column=1, padx=5, pady=2)
        
        self.key_status_label = ttk.Label(key_frame, text="No keys loaded", foreground="red")
        self.key_status_label.grid(row=1, column=0, columnspan=2, pady=5)
        
        # Algorithm selection
        algo_frame = ttk.LabelFrame(self.parent, text="Algorithm", padding=10)
        algo_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(algo_frame, text="Signature Algorithm:").grid(row=0, column=0, sticky='w', padx=5)
        self.sign_algo = tk.StringVar(value="ECDSA-SHA256")
        self.algo_combo = ttk.Combobox(algo_frame, textvariable=self.sign_algo,
                                       values=["ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "EdDSA"],
                                       state='readonly', width=20)
        self.algo_combo.grid(row=0, column=1, padx=5)
        
        ttk.Label(algo_frame, text="Note: EdDSA only for Ed25519 curve", 
                 font=('TkDefaultFont', 8, 'italic')).grid(row=1, column=0, columnspan=2, sticky='w', padx=5)
        
        # Message input
        msg_frame = ttk.LabelFrame(self.parent, text="Message", padding=10)
        msg_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(msg_frame, text="Input Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.msg_format = tk.StringVar(value="ASCII")
        ttk.Radiobutton(msg_frame, text="ASCII", variable=self.msg_format,
                       value="ASCII").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(msg_frame, text="Hex", variable=self.msg_format,
                       value="Hex").grid(row=0, column=2, sticky='w', padx=5)
        ttk.Button(msg_frame, text="Load from File",
                  command=self.load_message_file).grid(row=0, column=3, padx=5)
        
        ttk.Label(msg_frame, text="Message:").grid(row=1, column=0, sticky='nw', padx=5, pady=5)
        self.message_text = scrolledtext.ScrolledText(msg_frame, height=8, wrap=tk.WORD)
        self.message_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        msg_frame.columnconfigure(1, weight=1)
        
        # Signature
        sig_frame = ttk.LabelFrame(self.parent, text="Signature", padding=10)
        sig_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(sig_frame, text="Output Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.sig_format = tk.StringVar(value="Hex")
        ttk.Radiobutton(sig_frame, text="Hex", variable=self.sig_format,
                       value="Hex").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(sig_frame, text="Base64", variable=self.sig_format,
                       value="Base64").grid(row=0, column=2, sticky='w', padx=5)
        ttk.Button(sig_frame, text="Save to File",
                  command=self.save_signature_file).grid(row=0, column=3, padx=5)
        
        ttk.Label(sig_frame, text="Signature:").grid(row=1, column=0, sticky='nw', padx=5, pady=5)
        self.signature_text = scrolledtext.ScrolledText(sig_frame, height=8, wrap=tk.WORD)
        self.signature_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        sig_frame.columnconfigure(1, weight=1)
        
        # Operation buttons
        btn_frame = ttk.Frame(self.parent)
        btn_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Sign Message", command=self.sign_message).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Verify Signature", command=self.verify_signature).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Clear", command=self.clear_fields).pack(side='left', padx=5)
        
        # Result
        self.verify_result_label = ttk.Label(btn_frame, text="", font=('TkDefaultFont', 10, 'bold'))
        self.verify_result_label.pack(side='left', padx=20)
    
    def load_key(self, key_type):
        try:
            filename = filedialog.askopenfilename(
                title=f"Select {key_type} key file",
                filetypes=[("PEM files", "*.pem"), ("DER files", "*.der"), ("All files", "*.*")]
            )
            
            if not filename:
                return
            
            # Try PEM first
            try:
                if key_type == 'private':
                    pem_data = utils.read_file_text(filename)
                    self.private_key = ecc_module.load_private_key_from_pem(pem_data)
                    components, self.curve_name = ecc_module.extract_components_from_private_key(self.private_key)
                else:
                    pem_data = utils.read_file_text(filename)
                    self.public_key = ecc_module.load_public_key_from_pem(pem_data)
                    # Try to determine curve from public key
                    if hasattr(self.public_key, 'curve'):
                        curve = self.public_key.curve
                        for name, crv in ecc_module.CURVES.items():
                            if crv.name == curve.name:
                                self.curve_name = name
                                break
                    else:
                        # Ed25519
                        self.curve_name = "Ed25519"
            except:
                # Try DER
                if key_type == 'private':
                    der_data = utils.read_file_bytes(filename)
                    self.private_key = ecc_module.load_private_key_from_der(der_data)
                    components, self.curve_name = ecc_module.extract_components_from_private_key(self.private_key)
                else:
                    der_data = utils.read_file_bytes(filename)
                    self.public_key = ecc_module.load_public_key_from_der(der_data)
                    if hasattr(self.public_key, 'curve'):
                        curve = self.public_key.curve
                        for name, crv in ecc_module.CURVES.items():
                            if crv.name == curve.name:
                                self.curve_name = name
                                break
                    else:
                        self.curve_name = "Ed25519"
            
            self.update_key_status()
            self.update_algorithm_options()
            messagebox.showinfo("Success", f"{key_type.capitalize()} key loaded successfully! Curve: {self.curve_name}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key: {str(e)}")
    
    def update_key_status(self):
        status = []
        if self.private_key:
            status.append("Private key loaded")
        if self.public_key:
            status.append("Public key loaded")
        
        if status:
            status_text = ", ".join(status)
            if self.curve_name:
                status_text += f" ({self.curve_name})"
            self.key_status_label.config(text=status_text, foreground="green")
        else:
            self.key_status_label.config(text="No keys loaded", foreground="red")
    
    def update_algorithm_options(self):
        """Update algorithm options based on loaded curve."""
        if self.curve_name == "Ed25519":
            self.algo_combo.config(values=["EdDSA"])
            self.sign_algo.set("EdDSA")
        else:
            self.algo_combo.config(values=["ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512"])
            self.sign_algo.set("ECDSA-SHA256")
    
    def load_message_file(self):
        try:
            filename = filedialog.askopenfilename(title="Select message file")
            if filename:
                data = utils.read_file_bytes(filename)
                self.message_text.delete('1.0', tk.END)
                
                if self.msg_format.get() == "ASCII":
                    self.message_text.insert('1.0', utils.bytes_to_ascii(data))
                else:
                    self.message_text.insert('1.0', utils.bytes_to_hex(data))
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load file: {str(e)}")
    
    def save_signature_file(self):
        try:
            signature_data = self.signature_text.get('1.0', tk.END).strip()
            if not signature_data:
                messagebox.showwarning("Warning", "No signature to save!")
                return
            
            filename = filedialog.asksaveasfilename(
                title="Save signature",
                defaultextension=".sig",
                filetypes=[("Signature files", "*.sig"), ("All files", "*.*")]
            )
            
            if filename:
                if self.sig_format.get() == "Hex":
                    data = utils.hex_to_bytes(signature_data)
                else:
                    data = utils.base64_to_bytes(signature_data)
                
                utils.write_file_bytes(filename, data)
                messagebox.showinfo("Success", f"Signature saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save signature: {str(e)}")
    
    def sign_message(self):
        if not self.private_key:
            messagebox.showerror("Error", "Please load a private key first!")
            return
        
        try:
            message_data = self.message_text.get('1.0', tk.END).strip()
            if not message_data:
                messagebox.showwarning("Warning", "No message to sign!")
                return
            
            # Convert message to bytes
            if self.msg_format.get() == "ASCII":
                message = utils.ascii_to_bytes(message_data)
            else:
                message = utils.hex_to_bytes(message_data)
            
            # Sign
            algorithm = self.sign_algo.get()
            signature = ecc_module.ecc_sign(self.private_key, message, self.curve_name, algorithm)
            
            # Display signature
            self.signature_text.delete('1.0', tk.END)
            if self.sig_format.get() == "Hex":
                self.signature_text.insert('1.0', utils.bytes_to_hex(signature))
            else:
                self.signature_text.insert('1.0', utils.bytes_to_base64(signature))
            
            self.verify_result_label.config(text="")
            messagebox.showinfo("Success", "Message signed successfully!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Signing failed: {str(e)}")
    
    def verify_signature(self):
        if not self.public_key:
            messagebox.showerror("Error", "Please load a public key first!")
            return
        
        try:
            message_data = self.message_text.get('1.0', tk.END).strip()
            signature_data = self.signature_text.get('1.0', tk.END).strip()
            
            if not message_data or not signature_data:
                messagebox.showwarning("Warning", "Need both message and signature!")
                return
            
            # Convert to bytes
            if self.msg_format.get() == "ASCII":
                message = utils.ascii_to_bytes(message_data)
            else:
                message = utils.hex_to_bytes(message_data)
            
            if self.sig_format.get() == "Hex":
                signature = utils.hex_to_bytes(signature_data)
            else:
                signature = utils.base64_to_bytes(signature_data)
            
            # Verify
            algorithm = self.sign_algo.get()
            is_valid = ecc_module.ecc_verify(self.public_key, message, signature, 
                                            self.curve_name, algorithm)
            
            if is_valid:
                self.verify_result_label.config(text="✓ VALID SIGNATURE", foreground="green")
                messagebox.showinfo("Verification", "Signature is VALID!")
            else:
                self.verify_result_label.config(text="✗ INVALID SIGNATURE", foreground="red")
                messagebox.showwarning("Verification", "Signature is INVALID!")
            
        except Exception as e:
            self.verify_result_label.config(text="✗ VERIFICATION FAILED", foreground="red")
            messagebox.showerror("Error", f"Verification failed: {str(e)}")
    
    def clear_fields(self):
        self.message_text.delete('1.0', tk.END)
        self.signature_text.delete('1.0', tk.END)
        self.verify_result_label.config(text="")

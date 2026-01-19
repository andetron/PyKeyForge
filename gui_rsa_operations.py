"""
GUI for RSA Operations tab.
Handles encryption, decryption, signing, and verification.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import rsa_module
import utils


class RSAOperationsTab:
    def __init__(self, parent):
        self.parent = parent
        self.private_key = None
        self.public_key = None
        
        self.create_widgets()
    
    def create_widgets(self):
        # Create notebook for sub-operations
        notebook = ttk.Notebook(self.parent)
        notebook.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Tab 1: Encrypt/Decrypt
        crypt_frame = ttk.Frame(notebook)
        notebook.add(crypt_frame, text="Encrypt/Decrypt")
        self.create_encrypt_decrypt_tab(crypt_frame)
        
        # Tab 2: Sign/Verify
        sign_frame = ttk.Frame(notebook)
        notebook.add(sign_frame, text="Sign/Verify")
        self.create_sign_verify_tab(sign_frame)
    
    def create_encrypt_decrypt_tab(self, parent):
        # Key loading
        key_frame = ttk.LabelFrame(parent, text="Load Keys", padding=10)
        key_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(key_frame, text="Load Public Key (for encryption)", 
                  command=lambda: self.load_key('public')).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(key_frame, text="Load Private Key (for decryption)", 
                  command=lambda: self.load_key('private')).grid(row=0, column=1, padx=5, pady=2)
        
        self.key_status_label = ttk.Label(key_frame, text="No keys loaded", foreground="red")
        self.key_status_label.grid(row=1, column=0, columnspan=2, pady=5)
        
        # Algorithm selection
        algo_frame = ttk.LabelFrame(parent, text="Algorithm", padding=10)
        algo_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(algo_frame, text="Encryption Algorithm:").grid(row=0, column=0, sticky='w', padx=5)
        self.encrypt_algo = tk.StringVar(value="OAEP-SHA256")
        algo_combo = ttk.Combobox(algo_frame, textvariable=self.encrypt_algo,
                                  values=["PKCS1v15", "OAEP-SHA1", "OAEP-SHA256", "OAEP-SHA512"],
                                  state='readonly', width=20)
        algo_combo.grid(row=0, column=1, padx=5)
        
        # Input
        input_frame = ttk.LabelFrame(parent, text="Input", padding=10)
        input_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(input_frame, text="Input Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.input_format = tk.StringVar(value="ASCII")
        ttk.Radiobutton(input_frame, text="ASCII", variable=self.input_format, 
                       value="ASCII").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(input_frame, text="Hex", variable=self.input_format, 
                       value="Hex").grid(row=0, column=2, sticky='w', padx=5)
        ttk.Button(input_frame, text="Load from File", 
                  command=self.load_input_file).grid(row=0, column=3, padx=5)
        
        ttk.Label(input_frame, text="Input Data:").grid(row=1, column=0, sticky='nw', padx=5, pady=5)
        self.input_text = scrolledtext.ScrolledText(input_frame, height=8, wrap=tk.WORD)
        self.input_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        input_frame.columnconfigure(1, weight=1)
        
        # Operation buttons
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Encrypt", command=self.encrypt_data).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Decrypt", command=self.decrypt_data).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Clear", command=self.clear_crypt_fields).pack(side='left', padx=5)
        
        # Output
        output_frame = ttk.LabelFrame(parent, text="Output", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(output_frame, text="Output Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.output_format = tk.StringVar(value="Hex")
        ttk.Radiobutton(output_frame, text="ASCII", variable=self.output_format, 
                       value="ASCII").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(output_frame, text="Hex", variable=self.output_format, 
                       value="Hex").grid(row=0, column=2, sticky='w', padx=5)
        ttk.Button(output_frame, text="Save to File", 
                  command=self.save_output_file).grid(row=0, column=3, padx=5)
        
        ttk.Label(output_frame, text="Output Data:").grid(row=1, column=0, sticky='nw', padx=5, pady=5)
        self.output_text = scrolledtext.ScrolledText(output_frame, height=8, wrap=tk.WORD)
        self.output_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        output_frame.columnconfigure(1, weight=1)
    
    def create_sign_verify_tab(self, parent):
        # Key loading
        key_frame = ttk.LabelFrame(parent, text="Load Keys", padding=10)
        key_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(key_frame, text="Load Private Key (for signing)", 
                  command=lambda: self.load_key('private')).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(key_frame, text="Load Public Key (for verification)", 
                  command=lambda: self.load_key('public')).grid(row=0, column=1, padx=5, pady=2)
        
        self.sign_key_status_label = ttk.Label(key_frame, text="No keys loaded", foreground="red")
        self.sign_key_status_label.grid(row=1, column=0, columnspan=2, pady=5)
        
        # Algorithm selection
        algo_frame = ttk.LabelFrame(parent, text="Algorithm", padding=10)
        algo_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(algo_frame, text="Signature Algorithm:").grid(row=0, column=0, sticky='w', padx=5)
        self.sign_algo = tk.StringVar(value="PSS-SHA256")
        algo_combo = ttk.Combobox(algo_frame, textvariable=self.sign_algo,
                                  values=["PKCS1v15-SHA256", "PKCS1v15-SHA512", "PSS-SHA256", "PSS-SHA512"],
                                  state='readonly', width=20)
        algo_combo.grid(row=0, column=1, padx=5)
        
        # Message input
        msg_frame = ttk.LabelFrame(parent, text="Message", padding=10)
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
        self.message_text = scrolledtext.ScrolledText(msg_frame, height=6, wrap=tk.WORD)
        self.message_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        msg_frame.columnconfigure(1, weight=1)
        
        # Signature
        sig_frame = ttk.LabelFrame(parent, text="Signature", padding=10)
        sig_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(sig_frame, text="Signature (Hex):").grid(row=0, column=0, sticky='nw', padx=5, pady=5)
        self.signature_text = scrolledtext.ScrolledText(sig_frame, height=6, wrap=tk.WORD)
        self.signature_text.grid(row=0, column=1, padx=5, pady=5, sticky='ew')
        
        sig_frame.columnconfigure(1, weight=1)
        
        # Operation buttons
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Sign", command=self.sign_message).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Verify", command=self.verify_signature).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Clear", command=self.clear_sign_fields).pack(side='left', padx=5)
        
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
                    self.private_key = rsa_module.load_private_key_from_pem(pem_data)
                else:
                    pem_data = utils.read_file_text(filename)
                    self.public_key = rsa_module.load_public_key_from_pem(pem_data)
            except:
                # Try DER
                if key_type == 'private':
                    der_data = utils.read_file_bytes(filename)
                    self.private_key = rsa_module.load_private_key_from_der(der_data)
                else:
                    der_data = utils.read_file_bytes(filename)
                    self.public_key = rsa_module.load_public_key_from_der(der_data)
            
            self.update_key_status()
            messagebox.showinfo("Success", f"{key_type.capitalize()} key loaded successfully!")
            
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
            self.key_status_label.config(text=status_text, foreground="green")
            self.sign_key_status_label.config(text=status_text, foreground="green")
        else:
            self.key_status_label.config(text="No keys loaded", foreground="red")
            self.sign_key_status_label.config(text="No keys loaded", foreground="red")
    
    def load_input_file(self):
        try:
            filename = filedialog.askopenfilename(title="Select input file")
            if filename:
                data = utils.read_file_bytes(filename)
                self.input_text.delete('1.0', tk.END)
                
                if self.input_format.get() == "ASCII":
                    self.input_text.insert('1.0', utils.bytes_to_ascii(data))
                else:
                    self.input_text.insert('1.0', utils.bytes_to_hex(data))
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load file: {str(e)}")
    
    def save_output_file(self):
        try:
            output_data = self.output_text.get('1.0', tk.END).strip()
            if not output_data:
                messagebox.showwarning("Warning", "No output data to save!")
                return
            
            filename = filedialog.asksaveasfilename(
                title="Save output",
                defaultextension=".bin",
                filetypes=[("Binary files", "*.bin"), ("All files", "*.*")]
            )
            
            if filename:
                if self.output_format.get() == "ASCII":
                    data = utils.ascii_to_bytes(output_data)
                else:
                    data = utils.hex_to_bytes(output_data)
                
                utils.write_file_bytes(filename, data)
                messagebox.showinfo("Success", f"Output saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save file: {str(e)}")
    
    def encrypt_data(self):
        if not self.public_key:
            messagebox.showerror("Error", "Please load a public key first!")
            return
        
        try:
            input_data = self.input_text.get('1.0', tk.END).strip()
            if not input_data:
                messagebox.showwarning("Warning", "No input data!")
                return
            
            # Convert input to bytes
            if self.input_format.get() == "ASCII":
                plaintext = utils.ascii_to_bytes(input_data)
            else:
                plaintext = utils.hex_to_bytes(input_data)
            
            # Encrypt
            algorithm = self.encrypt_algo.get()
            ciphertext = rsa_module.rsa_encrypt(self.public_key, plaintext, algorithm)
            
            # Display output
            self.output_text.delete('1.0', tk.END)
            if self.output_format.get() == "ASCII":
                self.output_text.insert('1.0', utils.bytes_to_ascii(ciphertext))
            else:
                self.output_text.insert('1.0', utils.bytes_to_hex(ciphertext))
            
            messagebox.showinfo("Success", "Data encrypted successfully!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Encryption failed: {str(e)}")
    
    def decrypt_data(self):
        if not self.private_key:
            messagebox.showerror("Error", "Please load a private key first!")
            return
        
        try:
            input_data = self.input_text.get('1.0', tk.END).strip()
            if not input_data:
                messagebox.showwarning("Warning", "No input data!")
                return
            
            # Convert input to bytes
            if self.input_format.get() == "ASCII":
                ciphertext = utils.ascii_to_bytes(input_data)
            else:
                ciphertext = utils.hex_to_bytes(input_data)
            
            # Decrypt
            algorithm = self.encrypt_algo.get()
            plaintext = rsa_module.rsa_decrypt(self.private_key, ciphertext, algorithm)
            
            # Display output
            self.output_text.delete('1.0', tk.END)
            if self.output_format.get() == "ASCII":
                self.output_text.insert('1.0', utils.bytes_to_ascii(plaintext))
            else:
                self.output_text.insert('1.0', utils.bytes_to_hex(plaintext))
            
            messagebox.showinfo("Success", "Data decrypted successfully!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {str(e)}")
    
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
            signature = rsa_module.rsa_sign(self.private_key, message, algorithm)
            
            # Display signature
            self.signature_text.delete('1.0', tk.END)
            self.signature_text.insert('1.0', utils.bytes_to_hex(signature))
            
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
            
            signature = utils.hex_to_bytes(signature_data)
            
            # Verify
            algorithm = self.sign_algo.get()
            is_valid = rsa_module.rsa_verify(self.public_key, message, signature, algorithm)
            
            if is_valid:
                self.verify_result_label.config(text="✓ VALID SIGNATURE", foreground="green")
                messagebox.showinfo("Verification", "Signature is VALID!")
            else:
                self.verify_result_label.config(text="✗ INVALID SIGNATURE", foreground="red")
                messagebox.showwarning("Verification", "Signature is INVALID!")
            
        except Exception as e:
            self.verify_result_label.config(text="✗ VERIFICATION FAILED", foreground="red")
            messagebox.showerror("Error", f"Verification failed: {str(e)}")
    
    def clear_crypt_fields(self):
        self.input_text.delete('1.0', tk.END)
        self.output_text.delete('1.0', tk.END)
    
    def clear_sign_fields(self):
        self.message_text.delete('1.0', tk.END)
        self.signature_text.delete('1.0', tk.END)
        self.verify_result_label.config(text="")

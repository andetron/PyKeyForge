"""
GUI for ECC Keys tab.
Handles ECC key generation, component display, and format conversion.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import ecc_module
import utils


class ECCKeysTab:
    def __init__(self, parent):
        self.parent = parent
        self.current_private_key = None
        self.current_public_key = None
        self.current_components = None
        self.current_curve = "P-256"
        
        self.create_widgets()
    
    def create_widgets(self):
        # Create notebook for sub-tabs
        notebook = ttk.Notebook(self.parent)
        notebook.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Tab 1: Key Generation
        gen_frame = ttk.Frame(notebook)
        notebook.add(gen_frame, text="Generate Keys")
        self.create_generation_tab(gen_frame)
        
        # Tab 2: Load Key
        load_frame = ttk.Frame(notebook)
        notebook.add(load_frame, text="Load Key")
        self.create_load_tab(load_frame)
    
    def create_generation_tab(self, parent):
        # Curve selection
        curve_frame = ttk.LabelFrame(parent, text="Key Generation", padding=10)
        curve_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(curve_frame, text="Curve:").grid(row=0, column=0, sticky='w', padx=5)
        self.curve_var = tk.StringVar(value="P-256")
        curve_combo = ttk.Combobox(curve_frame, textvariable=self.curve_var,
                                   values=["P-256", "P-384", "P-521", "secp256k1", "Ed25519"],
                                   state='readonly', width=15)
        curve_combo.grid(row=0, column=1, padx=5)
        curve_combo.bind('<<ComboboxSelected>>', self.on_curve_change)
        
        ttk.Button(curve_frame, text="Generate ECC Key",
                  command=self.generate_key).grid(row=0, column=2, padx=5)
        
        # Components display
        comp_frame = ttk.LabelFrame(parent, text="ECC Key Components (Hexadecimal)", padding=10)
        comp_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Private key
        ttk.Label(comp_frame, text="Private Key (d):").grid(row=0, column=0, sticky='nw', padx=5, pady=2)
        self.private_key_widget = scrolledtext.ScrolledText(comp_frame, height=3, width=80, wrap=tk.WORD)
        self.private_key_widget.grid(row=0, column=1, padx=5, pady=2, sticky='ew')
        
        # Public key X
        ttk.Label(comp_frame, text="Public Key X:").grid(row=1, column=0, sticky='nw', padx=5, pady=2)
        self.public_x_widget = scrolledtext.ScrolledText(comp_frame, height=3, width=80, wrap=tk.WORD)
        self.public_x_widget.grid(row=1, column=1, padx=5, pady=2, sticky='ew')
        
        # Public key Y
        ttk.Label(comp_frame, text="Public Key Y:").grid(row=2, column=0, sticky='nw', padx=5, pady=2)
        self.public_y_widget = scrolledtext.ScrolledText(comp_frame, height=3, width=80, wrap=tk.WORD)
        self.public_y_widget.grid(row=2, column=1, padx=5, pady=2, sticky='ew')
        
        comp_frame.columnconfigure(1, weight=1)
        
        # Curve parameters
        param_frame = ttk.LabelFrame(parent, text="Curve Parameters", padding=10)
        param_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.curve_params_widget = scrolledtext.ScrolledText(param_frame, height=10, wrap=tk.WORD)
        self.curve_params_widget.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Export buttons
        export_frame = ttk.LabelFrame(parent, text="Export Keys", padding=10)
        export_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(export_frame, text="Save Private Key (PEM)",
                  command=lambda: self.save_key('private', 'pem')).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(export_frame, text="Save Private Key (DER)",
                  command=lambda: self.save_key('private', 'der')).grid(row=0, column=1, padx=5, pady=2)
        ttk.Button(export_frame, text="Save Public Key (PEM)",
                  command=lambda: self.save_key('public', 'pem')).grid(row=0, column=2, padx=5, pady=2)
        ttk.Button(export_frame, text="Save Public Key (DER)",
                  command=lambda: self.save_key('public', 'der')).grid(row=0, column=3, padx=5, pady=2)
    
    def create_load_tab(self, parent):
        # Load frame
        load_frame = ttk.LabelFrame(parent, text="Load Private Key", padding=10)
        load_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(load_frame, text="Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.load_format = tk.StringVar(value="PEM")
        ttk.Radiobutton(load_frame, text="PEM", variable=self.load_format,
                       value="PEM").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(load_frame, text="DER", variable=self.load_format,
                       value="DER").grid(row=0, column=2, sticky='w', padx=5)
        
        ttk.Button(load_frame, text="Load from File",
                  command=self.load_private_key).grid(row=1, column=0, columnspan=3, pady=10)
        
        # Key display
        key_frame = ttk.LabelFrame(parent, text="Loaded Key", padding=10)
        key_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.loaded_key_display = scrolledtext.ScrolledText(key_frame, height=10, wrap=tk.WORD)
        self.loaded_key_display.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Conversion and export
        convert_frame = ttk.LabelFrame(parent, text="Convert & Export", padding=10)
        convert_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(convert_frame, text="Convert PEM → DER",
                  command=lambda: self.convert_format('pem_to_der')).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(convert_frame, text="Convert DER → PEM",
                  command=lambda: self.convert_format('der_to_pem')).grid(row=0, column=1, padx=5, pady=2)
        ttk.Button(convert_frame, text="Extract & Save Public Key",
                  command=self.extract_public_key).grid(row=0, column=2, padx=5, pady=2)
    
    def on_curve_change(self, event=None):
        # Display curve parameters when curve is changed
        curve_name = self.curve_var.get()
        self.display_curve_parameters(curve_name)
    
    def generate_key(self):
        try:
            curve_name = self.curve_var.get()
            self.current_curve = curve_name
            self.current_private_key, self.current_components = ecc_module.generate_ecc_key(curve_name)
            self.current_public_key = self.current_private_key.public_key()
            
            # Display components
            self.display_components(self.current_components)
            
            # Display curve parameters
            self.display_curve_parameters(curve_name)
            
            messagebox.showinfo("Success", f"ECC key generated successfully for curve {curve_name}!")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate key: {str(e)}")
    
    def display_components(self, components):
        """Display ECC components in hex format."""
        # Private key
        self.private_key_widget.delete('1.0', tk.END)
        if components.private_key_int is not None:
            hex_value = utils.int_to_hex(components.private_key_int)
            formatted = utils.format_hex_display(hex_value)
            self.private_key_widget.insert('1.0', formatted)
        
        # Public key X
        self.public_x_widget.delete('1.0', tk.END)
        if components.public_key_x is not None:
            hex_value = utils.int_to_hex(components.public_key_x)
            formatted = utils.format_hex_display(hex_value)
            if components.curve_name == "Ed25519":
                self.public_x_widget.insert('1.0', f"Public Key (32 bytes):\n{formatted}")
            else:
                self.public_x_widget.insert('1.0', formatted)
        
        # Public key Y
        self.public_y_widget.delete('1.0', tk.END)
        if components.public_key_y is not None:
            hex_value = utils.int_to_hex(components.public_key_y)
            formatted = utils.format_hex_display(hex_value)
            self.public_y_widget.insert('1.0', formatted)
        elif components.curve_name == "Ed25519":
            self.public_y_widget.insert('1.0', "N/A (Ed25519 uses compressed public key)")
    
    def display_curve_parameters(self, curve_name):
        """Display curve parameters."""
        self.curve_params_widget.delete('1.0', tk.END)
        
        params = ecc_module.get_curve_parameters(curve_name)
        if params:
            param_text = f"Curve: {params.get('name', curve_name)}\n\n"
            param_text += f"Field Type: {params.get('field', 'N/A')}\n\n"
            
            if 'equation' in params:
                param_text += f"Equation: {params['equation']}\n\n"
            
            if 'prime' in params:
                param_text += f"Prime (p):\n{params['prime']}\n\n"
            
            if 'a' in params:
                param_text += f"Coefficient a:\n{params['a']}\n\n"
            
            if 'b' in params:
                param_text += f"Coefficient b:\n{params['b']}\n\n"
            
            if 'order' in params:
                param_text += f"Order (n):\n{params['order']}\n"
            
            self.curve_params_widget.insert('1.0', param_text)
    
    def save_key(self, key_type, format_type):
        if key_type == 'private' and self.current_private_key is None:
            messagebox.showerror("Error", "No private key generated!")
            return
        if key_type == 'public' and self.current_public_key is None:
            messagebox.showerror("Error", "No public key available!")
            return
        
        try:
            ext = 'pem' if format_type == 'pem' else 'der'
            filename = filedialog.asksaveasfilename(
                defaultextension=f".{ext}",
                filetypes=[(f"{format_type.upper()} files", f"*.{ext}"), ("All files", "*.*")]
            )
            
            if filename:
                if key_type == 'private':
                    if format_type == 'pem':
                        data = ecc_module.private_key_to_pem(self.current_private_key, self.current_curve)
                        utils.write_file_text(filename, data)
                    else:
                        data = ecc_module.private_key_to_der(self.current_private_key, self.current_curve)
                        utils.write_file_bytes(filename, data)
                else:
                    if format_type == 'pem':
                        data = ecc_module.public_key_to_pem(self.current_public_key, self.current_curve)
                        utils.write_file_text(filename, data)
                    else:
                        data = ecc_module.public_key_to_der(self.current_public_key, self.current_curve)
                        utils.write_file_bytes(filename, data)
                
                messagebox.showinfo("Success", f"Key saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save key: {str(e)}")
    
    def load_private_key(self):
        try:
            format_type = self.load_format.get()
            
            if format_type == "PEM":
                filename = filedialog.askopenfilename(
                    title="Select PEM file",
                    filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
                )
                if filename:
                    pem_data = utils.read_file_text(filename)
                    self.current_private_key = ecc_module.load_private_key_from_pem(pem_data)
                    self.loaded_key_display.delete('1.0', tk.END)
                    self.loaded_key_display.insert('1.0', pem_data)
            else:  # DER
                filename = filedialog.askopenfilename(
                    title="Select DER file",
                    filetypes=[("DER files", "*.der"), ("All files", "*.*")]
                )
                if filename:
                    der_data = utils.read_file_bytes(filename)
                    self.current_private_key = ecc_module.load_private_key_from_der(der_data)
                    self.loaded_key_display.delete('1.0', tk.END)
                    self.loaded_key_display.insert('1.0', f"DER data loaded ({len(der_data)} bytes)\n")
                    self.loaded_key_display.insert('2.0', f"Hex: {utils.bytes_to_hex(der_data)}")
            
            # Extract and display components
            self.current_components, self.current_curve = ecc_module.extract_components_from_private_key(self.current_private_key)
            self.current_public_key = self.current_private_key.public_key()
            self.display_components(self.current_components)
            self.display_curve_parameters(self.current_curve)
            
            messagebox.showinfo("Success", f"Private key loaded successfully! Curve: {self.current_curve}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key: {str(e)}")
    
    def convert_format(self, conversion):
        if self.current_private_key is None:
            messagebox.showerror("Error", "No key loaded!")
            return
        
        try:
            if conversion == 'pem_to_der':
                der_data = ecc_module.private_key_to_der(self.current_private_key, self.current_curve)
                filename = filedialog.asksaveasfilename(
                    defaultextension=".der",
                    filetypes=[("DER files", "*.der"), ("All files", "*.*")]
                )
                if filename:
                    utils.write_file_bytes(filename, der_data)
                    messagebox.showinfo("Success", f"Converted to DER and saved to {filename}")
            else:  # der_to_pem
                pem_data = ecc_module.private_key_to_pem(self.current_private_key, self.current_curve)
                filename = filedialog.asksaveasfilename(
                    defaultextension=".pem",
                    filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
                )
                if filename:
                    utils.write_file_text(filename, pem_data)
                    messagebox.showinfo("Success", f"Converted to PEM and saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to convert: {str(e)}")
    
    def extract_public_key(self):
        if self.current_private_key is None:
            messagebox.showerror("Error", "No private key loaded!")
            return
        
        try:
            public_key = ecc_module.get_public_key_from_private(self.current_private_key)
            pem_data = ecc_module.public_key_to_pem(public_key, self.current_curve)
            
            filename = filedialog.asksaveasfilename(
                defaultextension=".pem",
                filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
            )
            if filename:
                utils.write_file_text(filename, pem_data)
                messagebox.showinfo("Success", f"Public key extracted and saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to extract public key: {str(e)}")

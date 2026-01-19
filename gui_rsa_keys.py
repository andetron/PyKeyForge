"""
GUI for RSA Keys tab.
Handles key generation, component display, deduction, and format conversion.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import rsa_module
import utils


class RSAKeysTab:
    def __init__(self, parent):
        self.parent = parent
        self.current_private_key = None
        self.current_public_key = None
        self.current_components = None
        
        self.create_widgets()
    
    def create_widgets(self):
        # Create notebook for sub-tabs
        notebook = ttk.Notebook(self.parent)
        notebook.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Tab 1: Key Generation
        gen_frame = ttk.Frame(notebook)
        notebook.add(gen_frame, text="Generate Keys")
        self.create_generation_tab(gen_frame)
        
        # Tab 2: Key Deduction
        deduct_frame = ttk.Frame(notebook)
        notebook.add(deduct_frame, text="Deduce from Parameters")
        self.create_deduction_tab(deduct_frame)
        
        # Tab 3: Load Key
        load_frame = ttk.Frame(notebook)
        notebook.add(load_frame, text="Load Key")
        self.create_load_tab(load_frame)
    
    def create_generation_tab(self, parent):
        # Key size selection
        size_frame = ttk.LabelFrame(parent, text="Key Generation", padding=10)
        size_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(size_frame, text="Key Size (bits):").grid(row=0, column=0, sticky='w', padx=5)
        self.key_size_var = tk.StringVar(value="2048")
        size_combo = ttk.Combobox(size_frame, textvariable=self.key_size_var, 
                                   values=["512", "1024", "2048", "3072", "4096"], 
                                   state='readonly', width=15)
        size_combo.grid(row=0, column=1, padx=5)
        
        ttk.Button(size_frame, text="Generate RSA Key", 
                  command=self.generate_key).grid(row=0, column=2, padx=5)
        
        # Components display
        comp_frame = ttk.LabelFrame(parent, text="RSA Key Components (Hexadecimal)", padding=10)
        comp_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Create scrolled text widgets for each component
        components = [('P (Prime 1)', 'p'), ('Q (Prime 2)', 'q'), 
                     ('N (Modulus)', 'n'), ('E (Public Exponent)', 'e'), 
                     ('D (Private Exponent)', 'd')]
        
        self.component_widgets = {}
        for idx, (label, key) in enumerate(components):
            ttk.Label(comp_frame, text=label + ":").grid(row=idx, column=0, sticky='nw', padx=5, pady=2)
            text_widget = scrolledtext.ScrolledText(comp_frame, height=3, width=80, wrap=tk.WORD)
            text_widget.grid(row=idx, column=1, padx=5, pady=2, sticky='ew')
            self.component_widgets[key] = text_widget
        
        comp_frame.columnconfigure(1, weight=1)
        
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
    
    def create_deduction_tab(self, parent):
        # Input frame
        input_frame = ttk.LabelFrame(parent, text="Input Parameters", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        # Mode selection
        ttk.Label(input_frame, text="Deduction Mode:").grid(row=0, column=0, sticky='w', padx=5, pady=5)
        self.deduct_mode = tk.StringVar(value="pqe")
        ttk.Radiobutton(input_frame, text="From P, Q, E", variable=self.deduct_mode, 
                       value="pqe").grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(input_frame, text="From N, E", variable=self.deduct_mode, 
                       value="ne").grid(row=0, column=2, sticky='w', padx=5)
        
        # Input fields
        ttk.Label(input_frame, text="P (hex):").grid(row=1, column=0, sticky='w', padx=5, pady=2)
        self.p_entry = ttk.Entry(input_frame, width=60)
        self.p_entry.grid(row=1, column=1, columnspan=3, padx=5, pady=2, sticky='ew')
        
        ttk.Label(input_frame, text="Q (hex):").grid(row=2, column=0, sticky='w', padx=5, pady=2)
        self.q_entry = ttk.Entry(input_frame, width=60)
        self.q_entry.grid(row=2, column=1, columnspan=3, padx=5, pady=2, sticky='ew')
        
        ttk.Label(input_frame, text="N (hex):").grid(row=3, column=0, sticky='w', padx=5, pady=2)
        self.n_entry = ttk.Entry(input_frame, width=60)
        self.n_entry.grid(row=3, column=1, columnspan=3, padx=5, pady=2, sticky='ew')
        
        ttk.Label(input_frame, text="E (hex):").grid(row=4, column=0, sticky='w', padx=5, pady=2)
        self.e_entry = ttk.Entry(input_frame, width=60)
        self.e_entry.grid(row=4, column=1, columnspan=3, padx=5, pady=2, sticky='ew')
        self.e_entry.insert(0, "10001")  # Default e = 65537
        
        ttk.Button(input_frame, text="Deduce Components", 
                  command=self.deduce_components).grid(row=5, column=0, columnspan=4, pady=10)
        
        input_frame.columnconfigure(1, weight=1)
        
        # Result display
        result_frame = ttk.LabelFrame(parent, text="Deduced Components", padding=10)
        result_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.deduct_result = scrolledtext.ScrolledText(result_frame, height=15, wrap=tk.WORD)
        self.deduct_result.pack(fill='both', expand=True, padx=5, pady=5)
    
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
    
    def generate_key(self):
        try:
            key_size = int(self.key_size_var.get())
            self.current_private_key, self.current_components = rsa_module.generate_rsa_key(key_size)
            self.current_public_key = self.current_private_key.public_key()
            
            # Display components
            self.display_components(self.current_components)
            
            messagebox.showinfo("Success", f"RSA {key_size}-bit key generated successfully!")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate key: {str(e)}")
    
    def display_components(self, components):
        """Display RSA components in hex format."""
        comp_map = {
            'p': components.p,
            'q': components.q,
            'n': components.n,
            'e': components.e,
            'd': components.d
        }
        
        for key, value in comp_map.items():
            widget = self.component_widgets[key]
            widget.delete('1.0', tk.END)
            if value is not None:
                hex_value = utils.int_to_hex(value)
                formatted = utils.format_hex_display(hex_value)
                widget.insert('1.0', formatted)
    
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
                        data = rsa_module.private_key_to_pem(self.current_private_key)
                        utils.write_file_text(filename, data)
                    else:
                        data = rsa_module.private_key_to_der(self.current_private_key)
                        utils.write_file_bytes(filename, data)
                else:
                    if format_type == 'pem':
                        data = rsa_module.public_key_to_pem(self.current_public_key)
                        utils.write_file_text(filename, data)
                    else:
                        data = rsa_module.public_key_to_der(self.current_public_key)
                        utils.write_file_bytes(filename, data)
                
                messagebox.showinfo("Success", f"Key saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save key: {str(e)}")
    
    def deduce_components(self):
        try:
            mode = self.deduct_mode.get()
            
            if mode == "pqe":
                p_hex = self.p_entry.get().strip()
                q_hex = self.q_entry.get().strip()
                e_hex = self.e_entry.get().strip()
                
                if not p_hex or not q_hex or not e_hex:
                    messagebox.showerror("Error", "Please enter P, Q, and E values!")
                    return
                
                p = utils.hex_to_int(p_hex)
                q = utils.hex_to_int(q_hex)
                e = utils.hex_to_int(e_hex)
                
                components = rsa_module.deduce_from_pqe(p, q, e)
                
            else:  # mode == "ne"
                n_hex = self.n_entry.get().strip()
                e_hex = self.e_entry.get().strip()
                
                if not n_hex or not e_hex:
                    messagebox.showerror("Error", "Please enter N and E values!")
                    return
                
                n = utils.hex_to_int(n_hex)
                e = utils.hex_to_int(e_hex)
                
                components = rsa_module.deduce_from_ne(n, e)
            
            # Display results
            self.deduct_result.delete('1.0', tk.END)
            result_text = "Deduced RSA Components:\n\n"
            
            if components.p:
                result_text += f"P = {utils.int_to_hex(components.p)}\n\n"
            if components.q:
                result_text += f"Q = {utils.int_to_hex(components.q)}\n\n"
            if components.n:
                result_text += f"N = {utils.int_to_hex(components.n)}\n\n"
            if components.e:
                result_text += f"E = {utils.int_to_hex(components.e)}\n\n"
            if components.d:
                result_text += f"D = {utils.int_to_hex(components.d)}\n\n"
            else:
                result_text += "\nNote: Could not factor N. D cannot be computed.\n"
                result_text += "Factorization only works for small N values.\n"
            
            self.deduct_result.insert('1.0', result_text)
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to deduce components: {str(e)}")
    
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
                    self.current_private_key = rsa_module.load_private_key_from_pem(pem_data)
                    self.loaded_key_display.delete('1.0', tk.END)
                    self.loaded_key_display.insert('1.0', pem_data)
            else:  # DER
                filename = filedialog.askopenfilename(
                    title="Select DER file",
                    filetypes=[("DER files", "*.der"), ("All files", "*.*")]
                )
                if filename:
                    der_data = utils.read_file_bytes(filename)
                    self.current_private_key = rsa_module.load_private_key_from_der(der_data)
                    self.loaded_key_display.delete('1.0', tk.END)
                    self.loaded_key_display.insert('1.0', f"DER data loaded ({len(der_data)} bytes)\n")
                    self.loaded_key_display.insert('2.0', f"Hex: {utils.bytes_to_hex(der_data)}")
            
            # Extract and display components
            self.current_components = rsa_module.extract_components_from_private_key(self.current_private_key)
            self.current_public_key = self.current_private_key.public_key()
            self.display_components(self.current_components)
            
            messagebox.showinfo("Success", "Private key loaded successfully!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key: {str(e)}")
    
    def convert_format(self, conversion):
        if self.current_private_key is None:
            messagebox.showerror("Error", "No key loaded!")
            return
        
        try:
            if conversion == 'pem_to_der':
                der_data = rsa_module.private_key_to_der(self.current_private_key)
                filename = filedialog.asksaveasfilename(
                    defaultextension=".der",
                    filetypes=[("DER files", "*.der"), ("All files", "*.*")]
                )
                if filename:
                    utils.write_file_bytes(filename, der_data)
                    messagebox.showinfo("Success", f"Converted to DER and saved to {filename}")
            else:  # der_to_pem
                pem_data = rsa_module.private_key_to_pem(self.current_private_key)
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
            public_key = rsa_module.get_public_key_from_private(self.current_private_key)
            pem_data = rsa_module.public_key_to_pem(public_key)
            
            filename = filedialog.asksaveasfilename(
                defaultextension=".pem",
                filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
            )
            if filename:
                utils.write_file_text(filename, pem_data)
                messagebox.showinfo("Success", f"Public key extracted and saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to extract public key: {str(e)}")

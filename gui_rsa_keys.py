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
GUI for RSA Keys tab.
Handles key generation, component display, deduction, and format conversion.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog
import rsa_module
import utils


class RSAKeysTab:
    def __init__(self, parent, key_manager):
        self.parent = parent
        self.key_manager = key_manager
        
        self.create_widgets()
    
    def create_widgets(self):
        # Main layout: Left side (Controls), Right side (Display)
        main_paned = ttk.PanedWindow(self.parent, orient=tk.HORIZONTAL)
        main_paned.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Left Panel: Controls
        left_frame = ttk.Frame(main_paned)
        main_paned.add(left_frame, weight=1)
        
        # Right Panel: Display
        right_frame = ttk.Frame(main_paned)
        main_paned.add(right_frame, weight=2)
        
        # --- LEFT PANEL CONTENT ---
        
        # 1. Generation Section
        gen_frame = ttk.LabelFrame(left_frame, text="Generate New Key", padding=10)
        gen_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(gen_frame, text="Size:").pack(side='left', padx=5)
        self.key_size_var = tk.StringVar(value="2048")
        ttk.Combobox(gen_frame, textvariable=self.key_size_var, 
                     values=["512", "1024", "2048", "3072", "4096"], 
                     state='readonly', width=10).pack(side='left', padx=5)
        
        ttk.Button(gen_frame, text="Generate", 
                  command=self.generate_key).pack(side='left', padx=5)
        
        # 2. Load Section
        load_frame = ttk.LabelFrame(left_frame, text="Load / Deduce Key", padding=10)
        load_frame.pack(fill='x', padx=5, pady=5)
        
        btn_frame = ttk.Frame(load_frame)
        btn_frame.pack(fill='x', pady=2)
        ttk.Button(btn_frame, text="Load from File (PEM/DER)", 
                  command=self.load_from_file).pack(fill='x', pady=2)
        
        ttk.Label(load_frame, text="Or Paste PEM / Parameters:").pack(anchor='w', pady=2)
        
        # Tabbed input for Load/Deduce
        input_notebook = ttk.Notebook(load_frame)
        input_notebook.pack(fill='both', expand=True, pady=5)
        
        # Tab 1: PEM Input
        pem_frame = ttk.Frame(input_notebook)
        input_notebook.add(pem_frame, text="PEM Input")
        self.pem_input = scrolledtext.ScrolledText(pem_frame, height=8, width=30)
        self.pem_input.pack(fill='both', expand=True, padx=2, pady=2)
        ttk.Button(pem_frame, text="Load from Text", command=self.load_from_text).pack(fill='x', pady=2)
        
        # Tab 2: Parameters Input (Deduction)
        deduct_frame = ttk.Frame(input_notebook)
        input_notebook.add(deduct_frame, text="Deduce (Hex)")
        
        # P and Q
        pq_frame = ttk.Frame(deduct_frame)
        pq_frame.pack(fill='both', expand=True, pady=2)
        
        # P
        ttk.Label(pq_frame, text="P:").pack(anchor='w')
        self.p_entry = scrolledtext.ScrolledText(pq_frame, height=3)
        self.p_entry.pack(fill='x', expand=True, pady=1)
        
        # Q
        ttk.Label(pq_frame, text="Q:").pack(anchor='w')
        self.q_entry = scrolledtext.ScrolledText(pq_frame, height=3)
        self.q_entry.pack(fill='x', expand=True, pady=1)
        
        # N and E
        ne_frame = ttk.Frame(deduct_frame)
        ne_frame.pack(fill='both', expand=True, pady=2)
        
        # N
        ttk.Label(ne_frame, text="N (optional if P,Q set):").pack(anchor='w')
        self.n_entry = scrolledtext.ScrolledText(ne_frame, height=3)
        self.n_entry.pack(fill='x', expand=True, pady=1)
        
        # E
        ttk.Label(ne_frame, text="E (default 10001):").pack(anchor='w')
        self.e_entry = ttk.Entry(ne_frame) # E is usually small, Entry is fine
        self.e_entry.pack(fill='x')
        self.e_entry.insert(0, "10001")
        
        ttk.Button(deduct_frame, text="Deduce Components", 
                  command=self.deduce_keys).pack(fill='x', pady=5)

        # 3. Export Section
        export_frame = ttk.LabelFrame(left_frame, text="Export Current Key", padding=10)
        export_frame.pack(fill='x', padx=5, pady=5)
        
        grid_frame = ttk.Frame(export_frame)
        grid_frame.pack(fill='x')
        
        ttk.Button(grid_frame, text="Save Private (PEM)", 
                  command=lambda: self.save_key('private', 'pem')).grid(row=0, column=0, padx=2, pady=2, sticky='ew')
        ttk.Button(grid_frame, text="Save Public (PEM)", 
                  command=lambda: self.save_key('public', 'pem')).grid(row=0, column=1, padx=2, pady=2, sticky='ew')
        ttk.Button(grid_frame, text="Save Private (DER)", 
                  command=lambda: self.save_key('private', 'der')).grid(row=1, column=0, padx=2, pady=2, sticky='ew')
        ttk.Button(grid_frame, text="Save Public (DER)", 
                  command=lambda: self.save_key('public', 'der')).grid(row=1, column=1, padx=2, pady=2, sticky='ew')
        
        grid_frame.columnconfigure(0, weight=1)
        grid_frame.columnconfigure(1, weight=1)
        
        # --- RIGHT PANEL CONTENT ---
        
        # PEM Display (Read-only copy)
        pem_display_frame = ttk.LabelFrame(right_frame, text="Key PEM Format (Copy/Paste)", padding=10)
        pem_display_frame.pack(fill='x', padx=5, pady=5)
        
        self.pem_display = scrolledtext.ScrolledText(pem_display_frame, height=10, width=60)
        self.pem_display.pack(fill='both', expand=True)

        # Components Display
        comp_frame = ttk.LabelFrame(right_frame, text="Key Components (Hex)", padding=10)
        comp_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Create notebook for components to save space? Or just scrolled window.
        # Original request said "show always components". Scrolled window is better.
        
        canvas = tk.Canvas(comp_frame)
        scrollbar = ttk.Scrollbar(comp_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Component boxes
        self.comp_widgets = {}
        labels = [('N (Modulus)', 'n'), ('E (Public Exponent)', 'e'), 
                  ('D (Private Exponent)', 'd'), ('P (Prime 1)', 'p'), ('Q (Prime 2)', 'q')]
        
        for name, key in labels:
            f = ttk.Frame(scrollable_frame)
            f.pack(fill='x', pady=5, padx=5)
            ttk.Label(f, text=name + ":", font=('bold')).pack(anchor='w')
            txt = tk.Text(f, height=3, wrap=tk.WORD) # Plain text for easier coloring if needed
            txt.pack(fill='x', expand=True)
            self.comp_widgets[key] = txt
        
        # --- STATUS BAR ---
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        status_label = ttk.Label(self.parent, textvariable=self.status_var, relief=tk.SUNKEN, anchor='w')
        status_label.pack(side='bottom', fill='x', padx=5, pady=2)

    def set_status(self, msg, is_error=False):
        self.status_var.set(msg)
        print(f"Status: {msg}") # Debug log

    def update_displays(self, private_key=None, public_key=None, components=None):
        # Update Key Manager
        self.key_manager.rsa_key = private_key
        self.key_manager.rsa_pub_key = public_key
        # Clear/Set Components
        if components:
            self.display_component('n', components.n)
            self.display_component('e', components.e)
            self.display_component('d', components.d)
            self.display_component('p', components.p)
            self.display_component('q', components.q)
        
        # Update PEM Display
        self.pem_display.delete('1.0', tk.END)
        if private_key:
            self.pem_display.insert(tk.END, rsa_module.private_key_to_pem(private_key))
        elif public_key:
             self.pem_display.insert(tk.END, rsa_module.public_key_to_pem(public_key))

    def display_component(self, key, value):
        widget = self.comp_widgets[key]
        widget.delete('1.0', tk.END)
        if value:
            hex_str = utils.int_to_hex(value)
            formatted = utils.format_hex_display(hex_str)
            widget.insert(tk.END, formatted)

    def generate_key(self):
        try:
            size = int(self.key_size_var.get())
            self.set_status(f"Generating {size}-bit RSA key...")
            self.parent.update() # Force update
            
            priv, comps = rsa_module.generate_rsa_key(size)
            pub = priv.public_key()
            
            self.update_displays(priv, pub, comps)
            self.set_status(f"Successfully generated {size}-bit RSA key.")
        except Exception as e:
            self.set_status(f"Error generating key: {str(e)}", True)

    def load_from_file(self):
        filename = filedialog.askopenfilename(filetypes=[("Keys", "*.pem *.der"), ("All", "*.*")])
        if not filename: return
        
        try:
            # Try loading as Private PEM
            text_data = ""
            try:
                text_data = utils.read_file_text(filename)
                priv = rsa_module.load_private_key_from_pem(text_data)
                comps = rsa_module.extract_components_from_private_key(priv)
                self.update_displays(priv, priv.public_key(), comps)
                self.set_status("Loaded Private Key (PEM).")
                return
            except: pass
            
            # Try Public PEM
            try:
                pub = rsa_module.load_public_key_from_pem(text_data)
                # Public key has limited components (n, e)
                pub_nums = pub.public_numbers()
                comps = rsa_module.RSAKeyComponents(n=pub_nums.n, e=pub_nums.e)
                self.update_displays(None, pub, comps)
                self.set_status("Loaded Public Key (PEM). Only N and E available.")
                return
            except: pass
            
            # Try Binary (DER)
            bin_data = utils.read_file_bytes(filename)
            try:
                priv = rsa_module.load_private_key_from_der(bin_data)
                comps = rsa_module.extract_components_from_private_key(priv)
                self.update_displays(priv, priv.public_key(), comps)
                self.set_status("Loaded Private Key (DER).")
                return
            except: pass
             
            try:
                pub = rsa_module.load_public_key_from_der(bin_data)
                pub_nums = pub.public_numbers()
                comps = rsa_module.RSAKeyComponents(n=pub_nums.n, e=pub_nums.e)
                self.update_displays(None, pub, comps)
                self.set_status("Loaded Public Key (DER). Only N and E available.")
                return
            except: pass
            
            self.set_status("Failed to identify valid RSA key in file.", True)
            
        except Exception as e:
            self.set_status(f"Error loading file: {str(e)}", True)

    def load_from_text(self):
        text = self.pem_input.get('1.0', tk.END).strip()
        if not text:
            self.set_status("PEM input is empty.", True)
            return
            
        try:
            # Try Private
            try:
                priv = rsa_module.load_private_key_from_pem(text)
                comps = rsa_module.extract_components_from_private_key(priv)
                self.update_displays(priv, priv.public_key(), comps)
                self.set_status("Loaded Private Key from text.")
                return
            except: pass
            
            # Try Public
            try:
                pub = rsa_module.load_public_key_from_pem(text)
                pub_nums = pub.public_numbers()
                comps = rsa_module.RSAKeyComponents(n=pub_nums.n, e=pub_nums.e)
                self.update_displays(None, pub, comps)
                self.set_status("Loaded Public Key from text.")
                return
            except: pass
            
            self.set_status("Could not parse text as PEM key.", True)
            
        except Exception as e:
             self.set_status(f"Error parsing text: {str(e)}", True)

    def deduce_keys(self):
        p_str = self.p_entry.get('1.0', tk.END).strip()
        q_str = self.q_entry.get('1.0', tk.END).strip()
        n_str = self.n_entry.get('1.0', tk.END).strip()
        e_str = self.e_entry.get().strip() # E is still Entry
        
        try:
            e = utils.hex_to_int(e_str) if e_str else 65537
            
            if p_str and q_str:
                p = utils.hex_to_int(p_str)
                q = utils.hex_to_int(q_str)
                comps = rsa_module.deduce_from_pqe(p, q, e)
                # Reconstruct key object if possible
                # Note: creating a full python key object from raw numbers is complex without helper
                # For now we display components.
                self.update_displays(None, None, comps)
                self.set_status("Deduced components from P, Q, E.")
                
            elif n_str:
                n = utils.hex_to_int(n_str)
                comps = rsa_module.deduce_from_ne(n, e)
                self.update_displays(None, None, comps)
                if comps.p and comps.q:
                    self.set_status("Successfully factored N!")
                else:
                    self.set_status("Could not factor N (too large?), displayed N and E.")
            else:
                 self.set_status("Please provide (P and Q) OR (N).", True)
                 
        except Exception as ev:
            self.set_status(f"Deduction error: {str(ev)}", True)

    def save_key(self, key_type, fmt):
        if key_type == 'private' and not self.key_manager.rsa_key:
            self.set_status("No private key available to save.", True)
            return
        if key_type == 'public' and not (self.key_manager.rsa_pub_key or self.key_manager.rsa_key):
             self.set_status("No public key available to save.", True)
             return
             
        # Logic similar to previous save but using status bar
        try:
            ext = f".{fmt}"
            filename = filedialog.asksaveasfilename(defaultextension=ext)
            if not filename: return
            
            data = None
            is_bin = (fmt == 'der')
            
            if key_type == 'private':
                k = self.key_manager.rsa_key
                data = rsa_module.private_key_to_der(k) if is_bin else rsa_module.private_key_to_pem(k)
            else:
                k = self.key_manager.rsa_pub_key or self.key_manager.rsa_key.public_key()
                data = rsa_module.public_key_to_der(k) if is_bin else rsa_module.public_key_to_pem(k)
                
            if is_bin:
                utils.write_file_bytes(filename, data)
            else:
                utils.write_file_text(filename, data)
            self.set_status(f"Saved {key_type} key to {filename}")
            
        except Exception as e:
            self.set_status(f"Error saving: {str(e)}", True)

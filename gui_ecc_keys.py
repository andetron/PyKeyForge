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
GUI for ECC Keys tab.
Handles key generation, display, and format conversion.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog
import ecc_module
import utils

class ECCKeysTab:
    def __init__(self, parent, key_manager):
        self.parent = parent
        self.key_manager = key_manager
        
        self.create_widgets()
        
    def create_widgets(self):
        # Split Pane
        paned = ttk.PanedWindow(self.parent, orient=tk.HORIZONTAL)
        paned.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Left (Controls)
        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        
        # Right (Display)
        right = ttk.Frame(paned)
        paned.add(right, weight=2)
        
        # --- LEFT PANEL ---
        
        # Generation
        gen_frame = ttk.LabelFrame(left, text="Generate New Key", padding=10)
        gen_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(gen_frame, text="Curve:").pack(side='left', padx=5)
        self.curve_var = tk.StringVar(value="P-256")
        ttk.Combobox(gen_frame, textvariable=self.curve_var,
                     values=["P-256", "P-384", "P-521", "secp256k1", "Ed25519"],
                     state='readonly', width=15).pack(side='left', padx=5)
        
        ttk.Button(gen_frame, text="Generate", 
                  command=self.generate_key).pack(side='left', padx=5)
        
        # Load
        load_frame = ttk.LabelFrame(left, text="Load Key", padding=10)
        load_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(load_frame, text="Load from File (PEM/DER)", 
                  command=self.load_from_file).pack(fill='x', pady=2)
        
        ttk.Label(load_frame, text="Or Paste PEM:").pack(anchor='w')
        self.pem_input = scrolledtext.ScrolledText(load_frame, height=8)
        self.pem_input.pack(fill='both', expand=True, pady=2)
        ttk.Button(load_frame, text="Load from Text", 
                  command=self.load_from_text).pack(fill='x', pady=2)
        
        # Export
        export_frame = ttk.LabelFrame(left, text="Export Current Key", padding=10)
        export_frame.pack(fill='x', padx=5, pady=5)
        
        grid_frame = ttk.Frame(export_frame)
        grid_frame.pack(fill='x')
        
        ttk.Button(grid_frame, text="Save Private (PEM)", 
                  command=lambda: self.save_key('private', 'pem')).grid(row=0, column=0, sticky='ew', padx=2, pady=2)
        ttk.Button(grid_frame, text="Save Public (PEM)", 
                  command=lambda: self.save_key('public', 'pem')).grid(row=0, column=1, sticky='ew', padx=2, pady=2)
        ttk.Button(grid_frame, text="Save Private (DER)", 
                  command=lambda: self.save_key('private', 'der')).grid(row=1, column=0, sticky='ew', padx=2, pady=2)
        ttk.Button(grid_frame, text="Save Public (DER)", 
                  command=lambda: self.save_key('public', 'der')).grid(row=1, column=1, sticky='ew', padx=2, pady=2)
        grid_frame.columnconfigure(0, weight=1)
        grid_frame.columnconfigure(1, weight=1)
        
        # --- RIGHT PANEL ---
        
        # PEM Display
        pem_disp_frame = ttk.LabelFrame(right, text="Key PEM Format (Copy/Paste)", padding=10)
        pem_disp_frame.pack(fill='x', padx=5, pady=5)
        self.pem_display = scrolledtext.ScrolledText(pem_disp_frame, height=10)
        self.pem_display.pack(fill='both', expand=True)

        # Components
        comp_frame = ttk.LabelFrame(right, text="Components & Safe Curve Specs", padding=10)
        comp_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        self.comp_text = scrolledtext.ScrolledText(comp_frame, height=15)
        self.comp_text.pack(fill='both', expand=True)
        
        # --- STATUS BAR ---
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(self.parent, textvariable=self.status_var, relief=tk.SUNKEN, anchor='w').pack(side='bottom', fill='x', padx=5, pady=2)

    def set_status(self, msg, is_error=False):
        prefix = "❌ " if is_error else "✓ "
        self.status_var.set(prefix + msg)

    def update_displays(self, private_key=None, public_key=None, components=None):
        # Shared State
        self.key_manager.ecc_key = private_key
        self.key_manager.ecc_pub_key = public_key
        if components:
            self.key_manager.ecc_curve = components.curve_name
        
        # PEM Display
        self.pem_display.delete('1.0', tk.END)
        if private_key:
             self.pem_display.insert(tk.END, ecc_module.private_key_to_pem(private_key))
        elif public_key:
             self.pem_display.insert(tk.END, ecc_module.public_key_to_pem(public_key))
        
        # Components Display (Text based for simplicity)
        self.comp_text.delete('1.0', tk.END)
        if components:
            c = components
            txt = f"Curve: {c.curve_name}\n"
            if c.private_key_int:
                txt += f"\nPrivate Key (d):\n{utils.format_hex_display(utils.int_to_hex(c.private_key_int))}\n"
            if c.public_key_x:
                txt += f"\nPublic Key X:\n{utils.format_hex_display(utils.int_to_hex(c.public_key_x))}\n"
            if c.public_key_y:
                txt += f"\nPublic Key Y:\n{utils.format_hex_display(utils.int_to_hex(c.public_key_y))}\n"
            
            # Add Curve Params
            try:
                params = ecc_module.get_curve_parameters(c.curve_name)
                txt += "\n--- Curve Parameters ---\n"
                txt += f"Name: {params['name']}\n"
                txt += f"Prime (p):\n{utils.format_hex_display(utils.int_to_hex(params['p']))}\n"
                if 'a' in params: txt += f"Coeff a: {params['a']}\n"
                if 'b' in params: txt += f"Coeff b: {params['b']}\n"
                if 'order' in params: 
                    txt += f"Order (n):\n{utils.format_hex_display(utils.int_to_hex(params['order']))}\n"
            except:
                pass
                
            self.comp_text.insert(tk.END, txt)

    def generate_key(self):
        try:
            curve = self.curve_var.get()
            self.set_status(f"Generating {curve} key...")
            self.parent.update()
            
            priv, comps = ecc_module.generate_ecc_key(curve)
            pub = priv.public_key()
            
            self.update_displays(priv, pub, comps)
            self.set_status(f"Generated {curve} key.")
        except Exception as e:
            self.set_status(f"Error generating {curve}: {str(e)}", True)

    def load_from_file(self):
        filename = filedialog.askopenfilename()
        if not filename: return
        
        try:
            # Try Private
            try:
                data = utils.read_file_text(filename)
                priv = ecc_module.load_private_key_from_pem(data)
                comps, cname = ecc_module.extract_components_from_private_key(priv, "Unknown")
                # Fix: extract returns (components, curve_name)
                
                self.update_displays(priv, priv.public_key(), comps)
                self.set_status("Loaded Private Key from file.")
                return
            except: pass
            
            try:
                data = utils.read_file_bytes(filename)
                priv = ecc_module.load_private_key_from_der(data)
                comps, cname = ecc_module.extract_components_from_private_key(priv, "Unknown")
                self.update_displays(priv, priv.public_key(), comps)
                self.set_status("Loaded Private Key (DER).")
                return
            except: pass
            
            # Try Public... (Similar logic)
             
            self.set_status("Could not load valid ECC key.", True)
        except Exception as e:
            self.set_status(f"Load error: {str(e)}", True)

    def load_from_text(self):
        text = self.pem_input.get('1.0', tk.END).strip()
        if not text: return
        
        try:
             priv = ecc_module.load_private_key_from_pem(text)
             comps, cname = ecc_module.extract_components_from_private_key(priv, "Unknown")
             self.update_displays(priv, priv.public_key(), comps)
             self.set_status("Loaded Key from PEM text.")
        except Exception as e:
             self.set_status(f"Parse error: {str(e)}", True)

    def save_key(self, ktype, fmt):
        if ktype == 'private' and not self.key_manager.ecc_key:
             self.set_status("No private key.", True)
             return
        # ... (Save logic matches RSA generally)
        try:
            filename = filedialog.asksaveasfilename()
            if not filename: return
            
            data = None
            is_bin = (fmt == 'der')
            
            if ktype == 'private':
                 k = self.key_manager.ecc_key
                 data = ecc_module.private_key_to_der(k) if is_bin else ecc_module.private_key_to_pem(k)
            else:
                 k = self.key_manager.ecc_pub_key or self.key_manager.ecc_key.public_key()
                 data = ecc_module.public_key_to_der(k) if is_bin else ecc_module.public_key_to_pem(k)
            
            if is_bin: utils.write_file_bytes(filename, data)
            else: utils.write_file_text(filename, data)
            self.set_status(f"Saved to {filename}")
        except Exception as e:
            self.set_status(f"Save error: {str(e)}", True)

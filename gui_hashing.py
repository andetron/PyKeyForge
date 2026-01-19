"""
GUI for Hashing tab.
Handles various hash algorithms.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import hash_module
import utils


class HashingTab:
    def __init__(self, parent):
        self.parent = parent
        self.create_widgets()
    
    def create_widgets(self):
        # Algorithm selection
        algo_frame = ttk.LabelFrame(self.parent, text="Hash Algorithm", padding=10)
        algo_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(algo_frame, text="Algorithm:").grid(row=0, column=0, sticky='w', padx=5)
        self.hash_algo = tk.StringVar(value="SHA-256")
        algo_combo = ttk.Combobox(algo_frame, textvariable=self.hash_algo,
                                  values=hash_module.HASH_ALGORITHMS,
                                  state='readonly', width=20)
        algo_combo.grid(row=0, column=1, padx=5)
        algo_combo.bind('<<ComboboxSelected>>', self.on_algorithm_change)
        
        self.algo_info_label = ttk.Label(algo_frame, text="", font=('TkDefaultFont', 8, 'italic'))
        self.algo_info_label.grid(row=1, column=0, columnspan=2, sticky='w', padx=5, pady=5)
        
        # Input
        input_frame = ttk.LabelFrame(self.parent, text="Input", padding=10)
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
        self.input_text = scrolledtext.ScrolledText(input_frame, height=10, wrap=tk.WORD)
        self.input_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        input_frame.columnconfigure(1, weight=1)
        
        # Operation buttons
        btn_frame = ttk.Frame(self.parent)
        btn_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(btn_frame, text="Compute Hash", command=self.compute_hash).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Clear", command=self.clear_fields).pack(side='left', padx=5)
        
        # Output
        output_frame = ttk.LabelFrame(self.parent, text="Hash Output", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        ttk.Label(output_frame, text="Output Format:").grid(row=0, column=0, sticky='w', padx=5)
        self.output_format = tk.StringVar(value="Hex")
        ttk.Radiobutton(output_frame, text="Hex", variable=self.output_format,
                       value="Hex", command=self.update_output_format).grid(row=0, column=1, sticky='w', padx=5)
        ttk.Radiobutton(output_frame, text="Base64", variable=self.output_format,
                       value="Base64", command=self.update_output_format).grid(row=0, column=2, sticky='w', padx=5)
        ttk.Button(output_frame, text="Copy to Clipboard",
                  command=self.copy_to_clipboard).grid(row=0, column=3, padx=5)
        
        ttk.Label(output_frame, text="Hash:").grid(row=1, column=0, sticky='nw', padx=5, pady=5)
        self.output_text = scrolledtext.ScrolledText(output_frame, height=6, wrap=tk.WORD)
        self.output_text.grid(row=1, column=1, columnspan=3, padx=5, pady=5, sticky='ew')
        
        # Hash info
        ttk.Label(output_frame, text="Hash Length:").grid(row=2, column=0, sticky='w', padx=5)
        self.hash_length_label = ttk.Label(output_frame, text="")
        self.hash_length_label.grid(row=2, column=1, sticky='w', padx=5)
        
        output_frame.columnconfigure(1, weight=1)
        
        # Initialize algorithm info
        self.on_algorithm_change()
        
        # Store last hash result
        self.last_hash_bytes = None
    
    def on_algorithm_change(self, event=None):
        """Update algorithm information when selection changes."""
        algo = self.hash_algo.get()
        info = hash_module.get_hash_info(algo)
        self.algo_info_label.config(text=info['description'])
    
    def load_input_file(self):
        try:
            filename = filedialog.askopenfilename(title="Select input file")
            if filename:
                data = utils.read_file_bytes(filename)
                self.input_text.delete('1.0', tk.END)
                
                if self.input_format.get() == "ASCII":
                    try:
                        self.input_text.insert('1.0', utils.bytes_to_ascii(data))
                    except:
                        # If not valid UTF-8, switch to hex
                        self.input_format.set("Hex")
                        self.input_text.insert('1.0', utils.bytes_to_hex(data))
                        messagebox.showinfo("Info", "File contains binary data, switched to Hex format")
                else:
                    self.input_text.insert('1.0', utils.bytes_to_hex(data))
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load file: {str(e)}")
    
    def compute_hash(self):
        try:
            input_data = self.input_text.get('1.0', tk.END).strip()
            if not input_data:
                messagebox.showwarning("Warning", "No input data!")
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
            
            # Display output
            self.output_text.delete('1.0', tk.END)
            if self.output_format.get() == "Hex":
                self.output_text.insert('1.0', utils.bytes_to_hex(hash_bytes))
            else:
                self.output_text.insert('1.0', utils.bytes_to_base64(hash_bytes))
            
            # Update hash length
            bit_length = len(hash_bytes) * 8
            byte_length = len(hash_bytes)
            self.hash_length_label.config(text=f"{bit_length} bits ({byte_length} bytes)")
            
            messagebox.showinfo("Success", f"Hash computed successfully using {algorithm}!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Hash computation failed: {str(e)}")
    
    def update_output_format(self):
        """Update output display when format changes."""
        if self.last_hash_bytes is None:
            return
        
        self.output_text.delete('1.0', tk.END)
        if self.output_format.get() == "Hex":
            self.output_text.insert('1.0', utils.bytes_to_hex(self.last_hash_bytes))
        else:
            self.output_text.insert('1.0', utils.bytes_to_base64(self.last_hash_bytes))
    
    def copy_to_clipboard(self):
        try:
            output_data = self.output_text.get('1.0', tk.END).strip()
            if not output_data:
                messagebox.showwarning("Warning", "No hash to copy!")
                return
            
            self.parent.clipboard_clear()
            self.parent.clipboard_append(output_data)
            messagebox.showinfo("Success", "Hash copied to clipboard!")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to copy: {str(e)}")
    
    def clear_fields(self):
        self.input_text.delete('1.0', tk.END)
        self.output_text.delete('1.0', tk.END)
        self.hash_length_label.config(text="")
        self.last_hash_bytes = None

import cryptography
import cryptography.fernet
import cryptography.hazmat.backends.openssl
import cffi
import _cffi_backend
import base64
import os
import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk
from typing import List, Optional

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    raise SystemExit("Missing dependency: cryptography. Install with 'pip install cryptography'.")


class FernetApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Fernet File Encryptor / Decryptor")
        self.geometry("780x520")
        self.minsize(720, 480)

        # State
        self.key: Optional[bytes] = None
        self.selected_files: List[str] = []
        self.output_dir: Optional[str] = None

        self._build_ui()

    # -------------------- UI -------------------- #
    def _build_ui(self):
        pad = 8

        # Key frame
        key_frame = ttk.LabelFrame(self, text="Key Management")
        key_frame.pack(fill=tk.X, padx=pad, pady=(pad, 0))

        self.key_var = tk.StringVar()

        self.key_entry = ttk.Entry(key_frame, textvariable=self.key_var)
        self.key_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(pad, 0), pady=pad)

        ttk.Button(key_frame, text="Generate", command=self.generate_key).pack(side=tk.LEFT, padx=4, pady=pad)
        ttk.Button(key_frame, text="Load .key", command=self.load_key_from_file).pack(side=tk.LEFT, padx=4, pady=pad)
        ttk.Button(key_frame, text="Save .key", command=self.save_key_to_file).pack(side=tk.LEFT, padx=4, pady=pad)

        # Files frame
        files_frame = ttk.LabelFrame(self, text="Files")
        files_frame.pack(fill=tk.BOTH, expand=False, padx=pad, pady=pad)

        left = ttk.Frame(files_frame)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(pad, 0), pady=pad)

        btns = ttk.Frame(left)
        btns.pack(fill=tk.X)

        ttk.Button(btns, text="Add Files", command=self.add_files).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(btns, text="Remove Selected", command=self.remove_selected_files).pack(side=tk.LEFT, padx=4)
        ttk.Button(btns, text="Clear", command=self.clear_files).pack(side=tk.LEFT, padx=4)

        self.files_list = tk.Listbox(left, selectmode=tk.EXTENDED, height=8)
        self.files_list.pack(fill=tk.BOTH, expand=True, pady=(pad, 0))

        # Output frame
        out_frame = ttk.Frame(files_frame)
        out_frame.pack(side=tk.RIGHT, fill=tk.Y, padx=pad, pady=pad)

        ttk.Label(out_frame, text="Output folder").pack(anchor="w")
        self.out_var = tk.StringVar(value="(same as source)")
        self.out_entry = ttk.Entry(out_frame, textvariable=self.out_var, state="readonly", width=28)
        self.out_entry.pack(fill=tk.X, pady=(2, 4))
        ttk.Button(out_frame, text="Choose...", command=self.choose_output_dir).pack(fill=tk.X)
        ttk.Button(out_frame, text="Use source folders", command=self.clear_output_dir).pack(fill=tk.X, pady=(4, 0))

        # Actions frame
        actions = ttk.LabelFrame(self, text="Actions")
        actions.pack(fill=tk.X, padx=pad, pady=(0, pad))

        self.encrypt_btn = ttk.Button(actions, text="Encrypt", command=self.encrypt_files)
        self.encrypt_btn.pack(side=tk.LEFT, padx=pad, pady=pad)

        self.decrypt_btn = ttk.Button(actions, text="Decrypt", command=self.decrypt_files)
        self.decrypt_btn.pack(side=tk.LEFT, padx=pad, pady=pad)

        self.progress = ttk.Progressbar(actions, mode="determinate")
        self.progress.pack(fill=tk.X, expand=True, padx=pad, pady=pad)

        # Log / status
        log_frame = ttk.LabelFrame(self, text="Status Log")
        log_frame.pack(fill=tk.BOTH, expand=True, padx=pad, pady=(0, pad))

        self.log = tk.Text(log_frame, height=10, wrap=tk.WORD)
        self.log.pack(fill=tk.BOTH, expand=True, padx=pad, pady=pad)
        self.log.configure(state=tk.DISABLED)

        # Styling
        try:
            self.style = ttk.Style()
            if "clam" in self.style.theme_names():
                self.style.theme_use("clam")
        except Exception:
            pass

    # -------------------- Key helpers -------------------- #
    def set_key(self, key_b: bytes):
        # Validate Fernet key format (urlsafe base64 32 bytes)
        try:
            raw = base64.urlsafe_b64decode(key_b)
            if len(raw) != 32:
                raise ValueError
        except Exception:
            raise ValueError("Invalid Fernet key. It must be a 32-byte URL-safe base64 value.")
        self.key = key_b
        self.key_var.set(self.key.decode())
        self._log("Key loaded in memory.")

    def generate_key(self):
        key_b = Fernet.generate_key()
        self.set_key(key_b)
        self._log("Generated new Fernet key.")

    def load_key_from_file(self):
        path = filedialog.askopenfilename(title="Open .key file", filetypes=[("Key Files", "*.key"), ("All Files", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as f:
                key_b = f.read().strip()
            self.set_key(key_b)
            self._log(f"Loaded key from {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key: {e}")

    def save_key_to_file(self):
        if not self.ensure_key():
            return
        path = filedialog.asksaveasfilename(defaultextension=".key", filetypes=[("Key Files", "*.key"), ("All Files", "*.*")], title="Save key as")
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.key)
            self._log(f"Saved key to {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save key: {e}")

    def ensure_key(self) -> bool:
        # Check entry first (user may paste a key)
        entry_val = self.key_var.get().strip()
        if entry_val:
            try:
                self.set_key(entry_val.encode())
            except Exception:
                messagebox.showerror("Invalid Key", "The key in the entry box is not a valid Fernet key.")
                return False
        if not self.key:
            messagebox.showwarning("No Key", "Please generate, load, or paste a valid Fernet key first.")
            return False
        return True

    # -------------------- File selection -------------------- #
    def add_files(self):
        paths = filedialog.askopenfilenames(title="Select files to process")
        if not paths:
            return
        added = 0
        for p in paths:
            if p not in self.selected_files:
                self.selected_files.append(p)
                self.files_list.insert(tk.END, p)
                added += 1
        self._log(f"Added {added} file(s). Total: {len(self.selected_files)}")

    def remove_selected_files(self):
        sel = list(self.files_list.curselection())
        if not sel:
            return
        sel.reverse()  # remove from end
        for idx in sel:
            path = self.files_list.get(idx)
            self.selected_files.remove(path)
            self.files_list.delete(idx)
        self._log(f"Removed {len(sel)} selected file(s). Total: {len(self.selected_files)}")

    def clear_files(self):
        self.selected_files.clear()
        self.files_list.delete(0, tk.END)
        self._log("Cleared file list.")

    # -------------------- Output dir -------------------- #
    def choose_output_dir(self):
        d = filedialog.askdirectory(title="Choose output folder")
        if d:
            self.output_dir = d
            self.out_var.set(d)
            self._log(f"Output folder set to: {d}")

    def clear_output_dir(self):
        self.output_dir = None
        self.out_var.set("(same as source)")
        self._log("Output folder cleared (will use source folders).")

    # -------------------- Encrypt / Decrypt -------------------- #
    def encrypt_files(self):
        self._process_files(mode="encrypt")

    def decrypt_files(self):
        self._process_files(mode="decrypt")

    def _process_files(self, mode: str):
        if not self.ensure_key():
            return
        if not self.selected_files:
            messagebox.showinfo("No files", "Please add at least one file to process.")
            return

        fernet = Fernet(self.key)
        total = len(self.selected_files)
        self.progress.configure(maximum=total, value=0)

        errors = 0
        processed = 0

        # Disable buttons during work
        self._set_busy(True)

        try:
            for i, src in enumerate(self.selected_files, start=1):
                self.progress.configure(value=i - 1)
                self.progress.update_idletasks()

                try:
                    with open(src, "rb") as f:
                        data = f.read()

                    if mode == "encrypt":
                        out_data = fernet.encrypt(data)
                        dst = self._output_path(src, add_ext=True)
                    else:
                        try:
                            out_data = fernet.decrypt(data)
                        except InvalidToken:
                            raise InvalidToken("Wrong key or file is not a valid Fernet payload.")
                        dst = self._output_path(src, remove_ext=True)

                    # Ensure folder exists
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as w:
                        w.write(out_data)

                    processed += 1
                    self._log(f"✔ {mode.title()}ed: {os.path.basename(src)} -> {dst}")
                except Exception as e:
                    errors += 1
                    self._log(f"✖ Failed to {mode} '{src}': {e}")

            self.progress.configure(value=total)
            self.progress.update_idletasks()

            summary = f"Done. {processed} succeeded, {errors} failed."
            self._log("\n" + summary)
            messagebox.showinfo("Finished", summary)
        finally:
            self._set_busy(False)

    def _output_path(self, src: str, add_ext: bool = False, remove_ext: bool = False) -> str:
        directory = self.output_dir or os.path.dirname(src)
        name = os.path.basename(src)

        if add_ext:
            return os.path.join(directory, name + ".fernet")
        if remove_ext and name.endswith(".fernet"):
            return os.path.join(directory, name[:-7])  # remove ".fernet"
        if remove_ext:
            # If user tries to decrypt a file without .fernet, append .decrypted
            base, ext = os.path.splitext(name)
            return os.path.join(directory, base + ".decrypted" + ext)
        return os.path.join(directory, name)

    # -------------------- Utilities -------------------- #
    def _log(self, msg: str):
        self.log.configure(state=tk.NORMAL)
        self.log.insert(tk.END, msg + "\n")
        self.log.see(tk.END)
        self.log.configure(state=tk.DISABLED)

    def _set_busy(self, busy: bool):
        widgets = [self.encrypt_btn, self.decrypt_btn]
        for w in widgets:
            w.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.config(cursor="watch" if busy else "")
        self.update_idletasks()


if __name__ == "__main__":
    app = FernetApp()
    app.mainloop()

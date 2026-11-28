import os
import tkinter as tk
from tkinter import messagebox
from Crypto.Cipher import AES

BLOCK_SIZE = 16


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def to_16_bytes(text: str) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) < BLOCK_SIZE:
        return raw.ljust(BLOCK_SIZE, b" ")
    return raw[:BLOCK_SIZE]


class CbcAttackGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CBC Predictable IV - Chosen Plaintext Attack Simulator")
        self.root.geometry("760x620")
        self.root.configure(padx=16, pady=14)

        self.setup_scenario()
        self.build_ui()
        self.refresh_scenario_display()

    def setup_scenario(self):
        # Secret AES-128 key held only by the encryption oracle
        self.key = os.urandom(16)
        self.counter = 1

        # Secret plaintext block to recover/verify (16 bytes)
        self.secret_text = "AUTH_TOKEN=7391!"
        self.p_target = to_16_bytes(self.secret_text)

        # Step 1: Victim encrypts secret block using IV1
        self.iv1 = self.encrypt_next_iv()
        self.c_target = self.oracle_encrypt(self.p_target, self.iv1)

        # Step 2: Attacker predicts IV2
        self.iv2 = self.peek_next_iv()

    def peek_next_iv(self) -> bytes:
        return self.counter.to_bytes(BLOCK_SIZE, byteorder="big")

    def encrypt_next_iv(self) -> bytes:
        iv = self.peek_next_iv()
        self.counter += 1
        return iv

    def oracle_encrypt(self, block: bytes, iv: bytes) -> bytes:
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return cipher.encrypt(block)

    def build_ui(self):
        title = tk.Label(
            self.root,
            text="CBC Mode (Predictable IV) — Chosen-Plaintext Attack",
            font=("Segoe UI", 14, "bold"),
        )
        title.pack(anchor="w", pady=(0, 8))

        formula = tk.Label(
            self.root,
            text="Formula:  P_chosen = P_guess XOR IV1 XOR IV2    |    C_out = E_K(P_chosen XOR IV2) = E_K(P_guess XOR IV1)",
            font=("Consolas", 9),
            fg="#1f4e79",
        )
        formula.pack(anchor="w", pady=(0, 12))

        # --- Scenario Info Box ---
        info_frame = tk.LabelFrame(self.root, text="1. Observed Victim / Oracle State", padx=10, pady=8)
        info_frame.pack(fill="x", pady=(0, 10))

        self.lbl_secret = tk.Label(info_frame, font=("Consolas", 9))
        self.lbl_secret.pack(anchor="w")

        self.lbl_iv1 = tk.Label(info_frame, font=("Consolas", 9))
        self.lbl_iv1.pack(anchor="w")

        self.lbl_ctarget = tk.Label(info_frame, font=("Consolas", 9))
        self.lbl_ctarget.pack(anchor="w")

        self.lbl_iv2 = tk.Label(info_frame, font=("Consolas", 9), fg="#8a3b00")
        self.lbl_iv2.pack(anchor="w")

        # --- Attacker Guess Input Box ---
        guess_frame = tk.LabelFrame(self.root, text="2. Attacker Guess Input (P_guess)", padx=10, pady=8)
        guess_frame.pack(fill="x", pady=(0, 10))

        row = tk.Frame(guess_frame)
        row.pack(fill="x")

        tk.Label(row, text="Guess (up to 16 chars): ", font=("Segoe UI", 10)).pack(side="left")
        self.entry_guess = tk.Entry(row, font=("Consolas", 10), width=28)
        self.entry_guess.insert(0, "AUTH_TOKEN=7391!")
        self.entry_guess.pack(side="left", padx=(4, 10))

        tk.Button(row, text="Test Guess", command=self.test_single_guess, width=12).pack(side="left", padx=3)
        tk.Button(row, text="Run Sample Batch", command=self.run_sample_batch, width=15).pack(side="left", padx=3)
        tk.Button(row, text="Reset / New Key", command=self.reset_all, width=14).pack(side="left", padx=3)

        # --- Output Log Box ---
        log_frame = tk.LabelFrame(self.root, text="3. Attack Execution & Comparison Log", padx=10, pady=8)
        log_frame.pack(fill="both", expand=True)

        self.txt_log = tk.Text(log_frame, font=("Consolas", 9), wrap="word", height=16)
        self.txt_log.pack(fill="both", expand=True)

    def refresh_scenario_display(self):
        self.lbl_secret.config(text=f"Secret Plaintext (hidden from attacker) : [REDACTED - 16 bytes]")
        self.lbl_iv1.config(text=f"Known IV1 (hex)                        : {self.iv1.hex()}")
        self.lbl_ctarget.config(text=f"Observed C_target (hex)                : {self.c_target.hex()}")
        self.lbl_iv2.config(text=f"Predicted Next IV2 (hex)               : {self.iv2.hex()}")

    def log(self, message: str):
        self.txt_log.insert(tk.END, message + "\n")
        self.txt_log.see(tk.END)

    def evaluate_guess(self, guess_str: str):
        p_guess = to_16_bytes(guess_str)
        current_iv2 = self.peek_next_iv()

        # Construct P_chosen = P_guess XOR IV1 XOR IV2
        p_chosen = xor_bytes(xor_bytes(p_guess, self.iv1), current_iv2)

        # Submit P_chosen to oracle (which encrypts using current_iv2 and advances counter)
        used_iv = self.encrypt_next_iv()
        c_out = self.oracle_encrypt(p_chosen, used_iv)

        # Update displayed predicted IV2 for the next query
        self.iv2 = self.peek_next_iv()
        self.lbl_iv2.config(text=f"Predicted Next IV2 (hex)               : {self.iv2.hex()}")

        is_match = c_out == self.c_target
        self.log("-" * 68)
        self.log(f"P_guess (16B) : {p_guess!r}")
        self.log(f"Used IV2 (hex): {used_iv.hex()}")
        self.log(f"P_chosen (hex): {p_chosen.hex()}")
        self.log(f"C_out (hex)   : {c_out.hex()}")
        self.log(f"C_target (hex): {self.c_target.hex()}")
        if is_match:
            self.log(f"RESULT        : MATCH FOUND! Secret block confirmed as {p_guess.decode('utf-8')!r}")
        else:
            self.log("RESULT        : No match (C_out != C_target).")
        return is_match

    def test_single_guess(self):
        guess_str = self.entry_guess.get()
        if not guess_str:
            messagebox.showwarning("Empty Guess", "Please enter a candidate guess.")
            return
        self.evaluate_guess(guess_str)

    def run_sample_batch(self):
        samples = [
            "AUTH_TOKEN=0000!",
            "AUTH_TOKEN=1234!",
            "AUTH_TOKEN=7391!",
            "AUTH_TOKEN=9999!",
        ]
        for s in samples:
            if self.evaluate_guess(s):
                break

    def reset_all(self):
        self.txt_log.delete("1.0", tk.END)
        self.setup_scenario()
        self.refresh_scenario_display()
        self.log("Scenario reset with a new random 128-bit AES key and IV1 = 1.")


if __name__ == "__main__":
    root = tk.Tk()
    app = CbcAttackGUI(root)
    root.mainloop()
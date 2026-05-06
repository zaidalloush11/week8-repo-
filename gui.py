import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import pandas as pd
import pickle


class NetworkGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Threat Detector")
        self.geometry("900x600")

        self.model = None
        self.df = None

        # Top frame for controls
        ctrl = ttk.Frame(self)
        ctrl.pack(fill=tk.X, padx=8, pady=6)

        self.load_model_btn = ttk.Button(ctrl, text="Load Model", command=self.load_model)
        self.load_model_btn.pack(side=tk.LEFT, padx=4)

        self.load_csv_btn = ttk.Button(ctrl, text="Load CSV", command=self.load_csv)
        self.load_csv_btn.pack(side=tk.LEFT, padx=4)

        self.predict_sel_btn = ttk.Button(ctrl, text="Predict Selected Row", command=self.predict_selected)
        self.predict_sel_btn.pack(side=tk.LEFT, padx=8)

        # Manual input
        manual_frame = ttk.LabelFrame(self, text="Manual Input")
        manual_frame.pack(fill=tk.X, padx=8, pady=6)

        ttk.Label(manual_frame, text="bytes_sent:").grid(row=0, column=0, padx=4, pady=4)
        self.bytes_sent_var = tk.StringVar(value="0")
        ttk.Entry(manual_frame, textvariable=self.bytes_sent_var, width=12).grid(row=0, column=1)

        ttk.Label(manual_frame, text="bytes_received:").grid(row=0, column=2, padx=4)
        self.bytes_recv_var = tk.StringVar(value="0")
        ttk.Entry(manual_frame, textvariable=self.bytes_recv_var, width=12).grid(row=0, column=3)

        ttk.Label(manual_frame, text="login_attempts:").grid(row=0, column=4, padx=4)
        self.login_attempts_var = tk.StringVar(value="0")
        ttk.Entry(manual_frame, textvariable=self.login_attempts_var, width=12).grid(row=0, column=5)

        ttk.Button(manual_frame, text="Predict Manual", command=self.predict_manual).grid(row=0, column=6, padx=8)

        # Middle frame: treeview for CSV
        tree_frame = ttk.Frame(self)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=6)

        self.tree = ttk.Treeview(tree_frame, columns=("bytes_sent", "bytes_received", "login_attempts"), show="headings")
        self.tree.heading("bytes_sent", text="bytes_sent")
        self.tree.heading("bytes_received", text="bytes_received")
        self.tree.heading("login_attempts", text="login_attempts")
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=vsb.set)

        self.tree.bind("<<TreeviewSelect>>", self.on_row_select)

        # Bottom frame: details and result
        bottom = ttk.Frame(self)
        bottom.pack(fill=tk.X, padx=8, pady=6)

        self.details = tk.Text(bottom, height=6)
        self.details.pack(fill=tk.X, side=tk.LEFT, expand=True)

        self.result_var = tk.StringVar(value="No prediction yet")
        ttk.Label(bottom, textvariable=self.result_var, font=(None, 12, "bold"), foreground="blue").pack(side=tk.RIGHT, padx=8)

    def load_model(self):
        try:
            with open("isolation_forest.pkl", "rb") as f:
                self.model = pickle.load(f)
            messagebox.showinfo("Model", "Model loaded from isolation_forest.pkl")
        except Exception as e:
            messagebox.showerror("Error loading model", str(e))

    def load_csv(self):
        path = filedialog.askopenfilename(title="Open CSV", filetypes=[("CSV files", "*.csv"), ("All files", "*")])
        if not path:
            return
        try:
            self.df = pd.read_csv(path)
            # Clear tree
            for r in self.tree.get_children():
                self.tree.delete(r)

            # Insert up to 100 rows for performance
            for i, row in self.df.head(200).iterrows():
                self.tree.insert("", "end", iid=str(i), values=(row.get("bytes_sent", ""), row.get("bytes_received", ""), row.get("login_attempts", "")))

            messagebox.showinfo("CSV", f"Loaded {len(self.df)} rows from {path}")
        except Exception as e:
            messagebox.showerror("Error loading CSV", str(e))

    def on_row_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        if self.df is None:
            return
        try:
            row = self.df.loc[int(iid)]
        except Exception:
            # fallback if index differs
            row = self.df.iloc[int(iid)]

        self.details.delete("1.0", tk.END)
        self.details.insert(tk.END, row.to_string())

        # Populate manual inputs with selected row
        self.bytes_sent_var.set(str(row.get("bytes_sent", 0)))
        self.bytes_recv_var.set(str(row.get("bytes_received", 0)))
        self.login_attempts_var.set(str(row.get("login_attempts", 0)))

    def predict_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("No selection", "Please select a row first")
            return
        if self.model is None:
            messagebox.showwarning("No model", "Load the model first")
            return
        iid = sel[0]
        try:
            row = self.df.loc[int(iid)]
        except Exception:
            row = self.df.iloc[int(iid)]

        features = [row.get("bytes_sent", 0), row.get("bytes_received", 0), row.get("login_attempts", 0)]
        self._predict_and_show(features)

    def predict_manual(self):
        if self.model is None:
            messagebox.showwarning("No model", "Load the model first")
            return
        try:
            bs = float(self.bytes_sent_var.get())
            br = float(self.bytes_recv_var.get())
            la = float(self.login_attempts_var.get())
        except ValueError:
            messagebox.showerror("Invalid input", "Please enter numeric values")
            return

        self._predict_and_show([bs, br, la])

    def _predict_and_show(self, features):
        import numpy as np
        import pandas as pd

        df = pd.DataFrame([features], columns=["bytes_sent", "bytes_received", "login_attempts"])
        try:
            pred = self.model.predict(df)[0]
            status = "SUSPICIOUS ACTIVITY DETECTED" if pred == -1 else "Normal Traffic"
            self.result_var.set(status)
            # Append to details
            self.details.insert(tk.END, f"\n\nPrediction: {status} (code {int(pred)})")
        except Exception as e:
            messagebox.showerror("Prediction error", str(e))


if __name__ == '__main__':
    app = NetworkGUI()
    app.mainloop()

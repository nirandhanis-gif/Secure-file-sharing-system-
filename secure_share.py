import base64
import hashlib
import hmac
import os
import sqlite3
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, simpledialog, ttk

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DB_FILE = "share_vault.db"
BLOB_DIR = "share_blobs"
ITERS = 200_000


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    os.makedirs(BLOB_DIR, exist_ok=True)
    conn = open_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL,
            pw_hash BLOB NOT NULL,
            key_salt BLOB NOT NULL,
            enc_privkey BLOB NOT NULL,
            pubkey_pem BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            blob_name TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            uploaded_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS owner_keys (
            file_id INTEGER PRIMARY KEY,
            key_salt BLOB NOT NULL,
            wrapped_key BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS shares (
            file_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            sender_pub BLOB NOT NULL,
            wrapped_key BLOB NOT NULL,
            PRIMARY KEY (file_id, recipient_id)
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


def pw_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERS)


def fernet_from_pw(password: str, salt: bytes) -> Fernet:
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITERS).derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def fernet_from_ecdh(priv: x25519.X25519PrivateKey, pub: x25519.X25519PublicKey, ctx: bytes) -> Fernet:
    secret = HKDF(hashes.SHA256(), 32, None, ctx).derive(priv.exchange(pub))
    return Fernet(base64.urlsafe_b64encode(secret))


def add_log(conn: sqlite3.Connection, user_id: int | None, action: str, detail: str) -> None:
    conn.execute(
        "INSERT INTO audit_log (user_id, action, detail, created_at) VALUES (?, ?, ?, ?)",
        (user_id, action, detail, now_utc()),
    )


class VaultApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Secure File Sharing")
        self.geometry("860x520")
        self.user_id = None
        self.username = ""
        self.password = ""
        self.privkey = None
        self.pubkey_pem = b""
        self.show_login()

    def clear(self) -> None:
        for widget in self.winfo_children():
            widget.destroy()

    def show_login(self) -> None:
        self.clear()
        frame = ttk.Frame(self, padding=30)
        frame.place(relx=0.5, rely=0.5, anchor="center")

        ttk.Label(frame, text="Username").pack(anchor="w")
        u_entry = ttk.Entry(frame, width=32)
        u_entry.pack(pady=(0, 8))

        ttk.Label(frame, text="Password (8+ chars)").pack(anchor="w")
        p_entry = ttk.Entry(frame, show="*", width=32)
        p_entry.pack(pady=(0, 12))

        def auth(register: bool) -> None:
            name = u_entry.get().strip().lower()
            pw = p_entry.get()
            if not name or len(pw) < 8:
                messagebox.showwarning("Input Error", "Enter a username and 8+ character password.")
                return

            conn = open_db()
            row = conn.execute(
                "SELECT id, salt, pw_hash, key_salt, enc_privkey, pubkey_pem FROM users WHERE username = ?",
                (name,),
            ).fetchone()

            if register:
                if row:
                    conn.close()
                    messagebox.showerror("Error", "Username already exists.")
                    return
                salt, key_salt = os.urandom(16), os.urandom(16)
                priv = x25519.X25519PrivateKey.generate()
                pub_pem = priv.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                )
                priv_pem = priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                enc_priv = fernet_from_pw(pw, key_salt).encrypt(priv_pem)
                cur = conn.execute(
                    "INSERT INTO users (username, salt, pw_hash, key_salt, enc_privkey, pubkey_pem) VALUES (?, ?, ?, ?, ?, ?)",
                    (name, salt, pw_hash(pw, salt), key_salt, enc_priv, pub_pem),
                )
                uid = cur.lastrowid
                add_log(conn, uid, "REGISTER", f"Created {name}")
                conn.commit()
                conn.close()
            else:
                if not row:
                    conn.close()
                    messagebox.showerror("Error", "User not found.")
                    return
                uid, salt, stored_hash, key_salt, enc_priv, pub_pem = row
                if not hmac.compare_digest(pw_hash(pw, salt), stored_hash):
                    add_log(conn, uid, "LOGIN_FAIL", f"Wrong password for {name}")
                    conn.commit()
                    conn.close()
                    messagebox.showerror("Error", "Incorrect password.")
                    return
                priv_pem = fernet_from_pw(pw, key_salt).decrypt(enc_priv)
                priv = serialization.load_pem_private_key(priv_pem, password=None)
                add_log(conn, uid, "LOGIN", f"Signed in {name}")
                conn.commit()
                conn.close()

            self.user_id, self.username, self.password = uid, name, pw
            self.privkey, self.pubkey_pem = priv, pub_pem
            self.show_vault()

        ttk.Button(frame, text="Sign In", command=lambda: auth(False)).pack(fill="x", pady=2)
        ttk.Button(frame, text="Register", command=lambda: auth(True)).pack(fill="x")

    def show_vault(self) -> None:
        self.clear()
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text=f"Signed in: {self.username}").pack(side="left")
        ttk.Button(top, text="Sign Out", command=self.show_login).pack(side="right")
        ttk.Button(top, text="Audit Log", command=self.show_logs).pack(side="right", padx=6)

        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)

        my_tab = ttk.Frame(tabs, padding=8)
        shared_tab = ttk.Frame(tabs, padding=8)
        tabs.add(my_tab, text="My Files")
        tabs.add(shared_tab, text="Shared With Me")

        btns = ttk.Frame(my_tab)
        btns.pack(fill="x", pady=(0, 6))
        ttk.Button(btns, text="Import", command=self.import_file).pack(side="left", padx=2)
        ttk.Button(btns, text="Share", command=self.share_file).pack(side="left", padx=2)
        ttk.Button(btns, text="Revoke", command=self.revoke_share).pack(side="left", padx=2)
        ttk.Button(btns, text="Export", command=lambda: self.export_file(False)).pack(side="left", padx=2)
        ttk.Button(btns, text="Delete", command=self.delete_file).pack(side="left", padx=2)

        self.my_tree = ttk.Treeview(my_tab, columns=("id", "name", "size", "date"), show="headings")
        for col in ("id", "name", "size", "date"):
            self.my_tree.heading(col, text=col.upper())
        self.my_tree.pack(fill="both", expand=True)

        ttk.Button(shared_tab, text="Export Selected", command=lambda: self.export_file(True)).pack(anchor="w", pady=(0, 6))
        self.shared_tree = ttk.Treeview(shared_tab, columns=("id", "name", "owner", "size"), show="headings")
        for col in ("id", "name", "owner", "size"):
            self.shared_tree.heading(col, text=col.upper())
        self.shared_tree.pack(fill="both", expand=True)

        self.refresh()

    def refresh(self) -> None:
        self.my_tree.delete(*self.my_tree.get_children())
        self.shared_tree.delete(*self.shared_tree.get_children())
        conn = open_db()
        for row in conn.execute(
            "SELECT id, name, size, uploaded_at FROM files WHERE owner_id = ? ORDER BY id DESC", (self.user_id,)
        ):
            self.my_tree.insert("", "end", values=row)
        for row in conn.execute(
            """
            SELECT f.id, f.name, u.username, f.size
            FROM shares s JOIN files f ON f.id = s.file_id JOIN users u ON u.id = f.owner_id
            WHERE s.recipient_id = ?
            """,
            (self.user_id,),
        ):
            self.shared_tree.insert("", "end", values=row)
        conn.close()

    def selected_id(self, tree: ttk.Treeview) -> int | None:
        sel = tree.selection()
        if not sel:
            messagebox.showwarning("Select File", "Choose a file first.")
            return None
        return int(tree.item(sel[0], "values")[0])

    def import_file(self) -> None:
        path = filedialog.askopenfilename()
        if not path:
            return
        data = open(path, "rb").read()
        file_key = Fernet.generate_key()
        blob_name = os.urandom(16).hex() + ".bin"
        open(os.path.join(BLOB_DIR, blob_name), "wb").write(Fernet(file_key).encrypt(data))

        key_salt = os.urandom(16)
        wrapped = fernet_from_pw(self.password, key_salt).encrypt(file_key)
        digest = hashlib.sha256(data).hexdigest()

        conn = open_db()
        fid = conn.execute(
            "INSERT INTO files (owner_id, name, blob_name, sha256, size, uploaded_at) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, os.path.basename(path), blob_name, digest, len(data), now_utc()),
        ).lastrowid
        conn.execute("INSERT INTO owner_keys VALUES (?, ?, ?)", (fid, key_salt, wrapped))
        add_log(conn, self.user_id, "IMPORT", f"Imported file id={fid}")
        conn.commit()
        conn.close()
        self.refresh()

    def share_file(self) -> None:
        fid = self.selected_id(self.my_tree)
        if not fid:
            return
        recipient = simpledialog.askstring("Share", "Recipient username:")
        if not recipient:
            return
        recipient = recipient.strip().lower()

        conn = open_db()
        rec = conn.execute("SELECT id, pubkey_pem FROM users WHERE username = ?", (recipient,)).fetchone()
        ok = conn.execute("SELECT key_salt, wrapped_key FROM owner_keys WHERE file_id = ?", (fid,)).fetchone()
        if not rec or not ok:
            conn.close()
            messagebox.showerror("Error", "Recipient or file key not found.")
            return

        file_key = fernet_from_pw(self.password, ok[0]).decrypt(ok[1])
        rec_pub = serialization.load_pem_public_key(rec[1])
        ctx = f"share:{fid}:{self.user_id}->{rec[0]}".encode()
        wrapped = fernet_from_ecdh(self.privkey, rec_pub, ctx).encrypt(file_key)

        conn.execute(
            "INSERT OR REPLACE INTO shares VALUES (?, ?, ?, ?)",
            (fid, rec[0], self.pubkey_pem, wrapped),
        )
        add_log(conn, self.user_id, "SHARE", f"Shared id={fid} with {recipient}")
        conn.commit()
        conn.close()
        messagebox.showinfo("Shared", f"Shared with {recipient}.")

    def revoke_share(self) -> None:
        fid = self.selected_id(self.my_tree)
        if not fid:
            return
        recipient = simpledialog.askstring("Revoke", "Username to revoke:")
        if not recipient:
            return
        conn = open_db()
        conn.execute(
            "DELETE FROM shares WHERE file_id = ? AND recipient_id = (SELECT id FROM users WHERE username = ?)",
            (fid, recipient.strip().lower()),
        )
        add_log(conn, self.user_id, "REVOKE", f"Revoked {recipient} on id={fid}")
        conn.commit()
        conn.close()
        messagebox.showinfo("Revoked", "Share removed.")

    def export_file(self, shared: bool) -> None:
        fid = self.selected_id(self.shared_tree if shared else self.my_tree)
        if not fid:
            return
        conn = open_db()
        if shared:
            row = conn.execute(
                """
                SELECT f.name, f.blob_name, f.sha256, f.owner_id, s.sender_pub, s.wrapped_key
                FROM shares s JOIN files f ON f.id = s.file_id
                WHERE f.id = ? AND s.recipient_id = ?
                """,
                (fid, self.user_id),
            ).fetchone()
            name, blob_name, expected_sha, owner_id, sender_pub, wrapped = row
            pub = serialization.load_pem_public_key(sender_pub)
            file_key = fernet_from_ecdh(self.privkey, pub, f"share:{fid}:{owner_id}->{self.user_id}".encode()).decrypt(wrapped)
        else:
            row = conn.execute(
                """
                SELECT f.name, f.blob_name, f.sha256, o.key_salt, o.wrapped_key
                FROM files f JOIN owner_keys o ON o.file_id = f.id
                WHERE f.id = ? AND f.owner_id = ?
                """,
                (fid, self.user_id),
            ).fetchone()
            name, blob_name, expected_sha, key_salt, wrapped = row
            file_key = fernet_from_pw(self.password, key_salt).decrypt(wrapped)

        plaintext = Fernet(file_key).decrypt(open(os.path.join(BLOB_DIR, blob_name), "rb").read())
        if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), expected_sha):
            conn.close()
            messagebox.showerror("Error", "Hash mismatch.")
            return

        out = filedialog.asksaveasfilename(initialfile=name)
        if out:
            open(out, "wb").write(plaintext)
            add_log(conn, self.user_id, "EXPORT", f"Exported id={fid}")
            conn.commit()
        conn.close()

    def delete_file(self) -> None:
        fid = self.selected_id(self.my_tree)
        if not fid:
            return
        conn = open_db()
        row = conn.execute("SELECT blob_name FROM files WHERE id = ? AND owner_id = ?", (fid, self.user_id)).fetchone()
        if row:
            conn.execute("DELETE FROM owner_keys WHERE file_id = ?", (fid,))
            conn.execute("DELETE FROM shares WHERE file_id = ?", (fid,))
            conn.execute("DELETE FROM files WHERE id = ? AND owner_id = ?", (fid, self.user_id))
            add_log(conn, self.user_id, "DELETE", f"Deleted id={fid}")
            conn.commit()
            blob_path = os.path.join(BLOB_DIR, row[0])
            if os.path.exists(blob_path):
                os.remove(blob_path)
        conn.close()
        self.refresh()

    def show_logs(self) -> None:
        win = tk.Toplevel(self)
        win.title("Audit Log")
        win.geometry("650x340")
        tree = ttk.Treeview(win, columns=("time", "action", "detail"), show="headings")
        for col in ("time", "action", "detail"):
            tree.heading(col, text=col.upper())
        tree.pack(fill="both", expand=True, padx=8, pady=8)

        conn = open_db()
        for row in conn.execute(
            "SELECT created_at, action, detail FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 100",
            (self.user_id,),
        ):
            tree.insert("", "end", values=row)
        conn.close()


if __name__ == "__main__":
    init_db()
    VaultApp().mainloop()
    

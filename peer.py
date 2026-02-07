import socket
import threading
import json
import os
import time
import hashlib
import ssl
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

TRACKER_IP = '192.168.134.128'
TRACKER_PORT = 5000
MY_PORT = 6001
SHARE_DIR = "shared_files"

if not os.path.exists(SHARE_DIR): os.makedirs(SHARE_DIR)

class P2PApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure P2P File Sharer")
        self.root.geometry("650x550")
        top_frame = tk.Frame(root, pady=10)
        top_frame.pack(fill=tk.X)
        tk.Label(top_frame, text="Username:").pack(side=tk.LEFT, padx=5)
        self.entry_username = tk.Entry(top_frame, width=15)
        self.entry_username.pack(side=tk.LEFT, padx=5)
        btn_reg = tk.Button(top_frame, text="Register", command=self.register_with_tracker, bg="#dddddd")
        btn_reg.pack(side=tk.LEFT, padx=5)
        btn_list = tk.Button(top_frame, text="List Peers", command=self.get_peers, bg="#dddddd")
        btn_list.pack(side=tk.LEFT, padx=5)

        self.log_area = scrolledtext.ScrolledText(root, state='disabled', height=18)
        self.log_area.pack(padx=10, pady=5, fill=tk.BOTH, expand=True)

        action_frame = tk.Frame(root, pady=10)
        action_frame.pack(fill=tk.X)

        tk.Label(action_frame, text="Target IP:").pack(side=tk.LEFT, padx=5)
        self.entry_target_ip = tk.Entry(action_frame, width=15)
        self.entry_target_ip.pack(side=tk.LEFT, padx=5)

        tk.Label(action_frame, text="Msg:").pack(side=tk.LEFT, padx=5)
        self.entry_msg = tk.Entry(action_frame, width=20)
        self.entry_msg.pack(side=tk.LEFT, padx=5)

        btn_send_chat = tk.Button(action_frame, text="Send Chat", command=self.send_chat, bg="lightblue")
        btn_send_chat.pack(side=tk.LEFT, padx=5)

        btn_send_file = tk.Button(action_frame, text="Send File...", command=self.send_file_dialog, bg="lightgreen")
        btn_send_file.pack(side=tk.LEFT, padx=5)

        threading.Thread(target=self.p2p_listener, daemon=True).start()
        self.log("System", f"App started. Shared folder: {SHARE_DIR}")
        self.log("System", f"Listening securely on port {MY_PORT}...")

    def log(self, sender, message):
        """Updates the text box safely"""
        self.log_area.config(state='normal')
        self.log_area.insert(tk.END, f"[{sender}] {message}\n")
        self.log_area.see(tk.END)
        self.log_area.config(state='disabled')

    def calculate_md5(self, filepath):
        hash_md5 = hashlib.md5()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()

    def create_ssl_context(self, server_side=False):
        """Creates an SSL context for encryption"""
        if server_side:
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    def p2p_listener(self):
        """Waits for secure connections from other peers"""
        try:
            bind_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            bind_sock.bind(('0.0.0.0', MY_PORT))
            bind_sock.listen(5)

            context = self.create_ssl_context(server_side=True)
            secure_sock = context.wrap_socket(bind_sock, server_side=True)

            while True:
                client, addr = secure_sock.accept()
                threading.Thread(target=self.handle_incoming, args=(client,)).start()
        except Exception as e:
            self.log("Error", f"Listener failed: {e}")

    def handle_incoming(self, client_socket):
        try:
            header_bytes = client_socket.recv(1024).decode('utf-8')
            header = json.loads(header_bytes)

            if header['type'] == 'CHAT':
                self.log(header['sender'], header['content'])

            elif header['type'] == 'FILE':
                filename = os.path.basename(header['filename'])
                filesize = header['filesize']
                expected_md5 = header['md5']

                self.log("Incoming", f"Receiving file: {filename} ({filesize} bytes)...")
                client_socket.send("OK".encode('utf-8'))

                save_path = os.path.join(SHARE_DIR, f"received_{filename}")
                received_bytes = 0

                with open(save_path, 'wb') as f:
                    while received_bytes < filesize:
                        chunk = client_socket.recv(4096)
                        if not chunk: break
                        f.write(chunk)
                        received_bytes += len(chunk)

                        actual_md5 = self.calculate_md5(save_path)
                if actual_md5 == expected_md5:
                    self.log("Success", f"File saved & Verified: {filename}")
                else:
                    self.log("WARNING", f"File Corruption Detected in {filename}")

        except Exception as e:
            self.log("Error", f"Connection error: {e}")
        finally:
            client_socket.close()

    def connect_to_peer(self, target_ip, data_type, content):
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            context = self.create_ssl_context(server_side=False)
            secure_sock = context.wrap_socket(raw_sock, server_hostname=target_ip)
            secure_sock.connect((target_ip, MY_PORT))

            if data_type == 'CHAT':
                msg = {"type": "CHAT", "sender": self.entry_username.get() or "Peer", "content": content}
                secure_sock.send(json.dumps(msg).encode('utf-8'))
                self.log("Me", f"Sent: {content}")

            elif data_type == 'FILE':
                filepath = content
                filename = os.path.basename(filepath)
                filesize = os.path.getsize(filepath)
                md5 = self.calculate_md5(filepath)

                header = {"type": "FILE", "filename": filename, "filesize": filesize, "md5": md5}
                secure_sock.send(json.dumps(header).encode('utf-8'))

                if secure_sock.recv(1024).decode() == "OK":
                    self.log("Upload", f"Sending {filename}...")
                    with open(filepath, 'rb') as f:
                        while True:
                            chunk = f.read(4096)
                            if not chunk: break
                            secure_sock.send(chunk)
                    self.log("Upload", "File sent successfully.")

            secure_sock.close()
        except Exception as e:
            self.log("Error", f"Send failed: {e}")


    def register_with_tracker(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((TRACKER_IP, TRACKER_PORT))
            username = self.entry_username.get()
            s.send(json.dumps({"cmd": "REGISTER", "username": username}).encode())
            resp = json.loads(s.recv(1024).decode())
            self.log("Tracker", resp['msg'])
            s.close()
        except Exception as e:
            self.log("Tracker", f"Connection failed: {e}")

    def get_peers(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((TRACKER_IP, TRACKER_PORT))
            s.send(json.dumps({"cmd": "LIST"}).encode())
            resp = json.loads(s.recv(4096).decode())
            self.log("Tracker", f"Online Peers: {resp['peers']}")
            s.close()
        except: self.log("Tracker", "Failed to get list")

    def send_chat(self):
        ip = self.entry_target_ip.get()
        msg = self.entry_msg.get()
        if ip and msg:
            self.connect_to_peer(ip, 'CHAT', msg)
            self.entry_msg.delete(0, tk.END)

    def send_file_dialog(self):
        ip = self.entry_target_ip.get()
        if not ip:
            messagebox.showwarning("Input Error", "Enter Target IP first!")
            return
        filename = filedialog.askopenfilename(initialdir=SHARE_DIR)
        if filename: self.connect_to_peer(ip, 'FILE', filename)

if __name__ == "__main__":
    root = tk.Tk()
    app = P2PApp(root)
    root.mainloop()

import socket
import threading
import json

SERVER_PORT = 5000
peers = {}

def handle_client(conn, addr):
    print(f"[NEW CONNECTION] {addr} connected.")
    try:
        data = conn.recv(1024).decode('utf-8')
        if not data: return

        request = json.loads(data)
        command = request.get("cmd")

        if command == "REGISTER":
            username = request.get("username")
            peers[username] = addr[0]
            print(f"[REGISTER] User '{username}' registered with IP {addr[0]}")
            conn.send(json.dumps({"msg": "You are registered!"}).encode('utf-8'))

        elif command == "LIST":
            print(f"[LIST REQUEST] Sending list to {addr[0]}")
            conn.send(json.dumps({"peers": peers}).encode('utf-8'))

    except Exception as e:
        print(f"[ERROR] {e}")
    finally:
        conn.close()

def start_tracker():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('0.0.0.0', SERVER_PORT))
    server.listen()
    print(f"[STARTING] Tracker running on port {SERVER_PORT}...")

    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr)).start()

if __name__ == "__main__":
    start_tracker()

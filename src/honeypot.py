# src/honeypot.py
import socket
import threading
import os
import json
from datetime import datetime
from .store import ensure_db, create_session, add_command, end_session

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class Honeypot:

    def __init__(self):
        settings_path = os.path.join(BASE, "config", "settings.json")
        settings = json.load(open(settings_path))

        self.host = settings["host"]
        self.port = settings["port"]
        self.log_file = os.path.join(BASE, settings["log_file"])

        ensure_db()  # Create the DB if missing

        # Ensure logs folder exists
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)

    def start(self):
        print(f"[+] Honeypot running on {self.host}:{self.port}")

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((self.host, self.port))
        server.listen(5)

        while True:
            client, addr = server.accept()
            thread = threading.Thread(target=self.handle_client, args=(client, addr))
            thread.start()

    def handle_client(self, client, addr):
        ip, rport = addr
        session_id = create_session(ip, rport)

        print(f"[+] New attacker session {session_id} from {ip}:{rport}")

        with open(self.log_file, "a") as f:
            f.write(f"{datetime.utcnow().isoformat()}Z Connection from {ip}:{rport}\n")

        try:
            client.send(b"Welcome to the system. Type commands:\n")

            while True:
                client.send(b"> ")

                data = client.recv(1024)
                if not data:
                    break

                cmd = data.decode(errors="ignore").strip()
                add_command(session_id, cmd)

                client.send(f"You entered: {cmd}\n".encode())

        except Exception as e:
            print("Error:", e)

        finally:
            end_session(session_id)
            client.close()
            print(f"[x] Session {session_id} closed.")

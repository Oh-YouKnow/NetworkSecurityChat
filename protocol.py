
import socket
import json
import time
import base64
import threading


from crypto import (
    encrypt_message,
    decrypt_message,
    generate_hmac,
    verify_hmac
)


class SecureConnection:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""
        self.closed = False

        self.session_key = None
        self.mac_key = None

        self.send_sequence = 0
        self.receive_sequence = 0

        self.timestamp_window = 60

        self.send_lock = threading.Lock()

    def establish_session(self, session_key, mac_key, session_id):
        self.session_key = session_key
        self.mac_key = mac_key
        self.session_id = session_id

        self.send_sequence = 0
        self.receive_sequence = 0

    def get_next_send_sequence(self):
        sequence = self.send_sequence
        self.send_sequence += 1
        return sequence

    def validate_receive_sequence(self, sequence):
        if sequence != self.receive_sequence:
            raise ValueError(
                f"Invalid sequence number: expected {self.receive_sequence}, "
                f"received {sequence}"
            )

        self.receive_sequence += 1

    def send(self, message):
        with self.send_lock:
            if self.closed:
                raise ConnectionError("Connection is closed")

            message = message.copy()
            message.setdefault("timestamp", time.time())

            if self.session_key is not None:
                sequence = self.get_next_send_sequence()

                message["sequence"] = sequence
                message["session_id"] = self.session_id

                plaintext = json.dumps(
                    message, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")

                ciphertext = encrypt_message(
                    self.session_key, sequence, plaintext
                )

                protected_message = {
                    "type": "PROTECTED_MESSAGE",
                    "sequence": sequence,
                    "session_id": self.session_id,
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii")
                }

                protected_message["mac"] = base64.b64encode(
                    generate_hmac(self.mac_key, protected_message)
                ).decode("ascii")

                data = json.dumps(protected_message).encode("utf-8") + b"\n"

            else:
                data = json.dumps(message).encode("utf-8") + b"\n"

            self.sock.sendall(data)

    def receive(self):
        if self.closed:
            raise ConnectionError("Connection is closed")

        while b"\n" not in self.buffer:
            chunk = self.sock.recv(4096)

            if not chunk:
                self.close()
                raise ConnectionError("Connection closed by peer")

            self.buffer += chunk

        line, self.buffer = self.buffer.split(b"\n", 1)
        message = json.loads(line.decode("utf-8"))

        if self.session_key is not None:
            if message.get("type") != "PROTECTED_MESSAGE":
                raise ValueError("Unprotected message received during secure session")

            sequence = message.get("sequence")

            if sequence != self.receive_sequence:
                raise ValueError("Invalid sequence number")

            if message.get("session_id") != self.session_id:
                raise ValueError("Invalid session ID")

            received_mac = message.get("mac")

            authenticated_data = {
                key: value
                for key, value in message.items()
                if key != "mac"
            }

            try:
                received_mac = base64.b64decode(received_mac, validate=True)
                ciphertext = base64.b64decode(message.get("ciphertext", ""), validate=True)
            except Exception:
                raise ValueError("Invalid protected message encoding")

            if not verify_hmac(self.mac_key, authenticated_data, received_mac):
                raise ValueError("Message HMAC verification failed")

            plaintext = decrypt_message(self.session_key, sequence, ciphertext)

            message = json.loads(plaintext.decode("utf-8"))

            timestamp = message.get("timestamp")

            if (
                not isinstance(timestamp, (int, float))
                or isinstance(timestamp, bool)
                or abs(time.time() - timestamp) > self.timestamp_window
            ):
                raise ValueError("Message has an invalid or expired timestamp")

            self.validate_receive_sequence(sequence)

            return message

        timestamp = message.get("timestamp")

        if (
            not isinstance(timestamp, (int, float))
            or isinstance(timestamp, bool)
            or abs(time.time() - timestamp) > self.timestamp_window
        ):
            raise ValueError("Message has an invalid or expired timestamp")

        return message

    def close(self):
        if not self.closed:
            self.closed = True

            self.session_key = None
            self.mac_key = None

            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            self.sock.close()

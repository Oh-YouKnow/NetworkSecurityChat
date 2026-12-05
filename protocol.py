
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

from risk import RiskMonitor, RISK_WEIGHTS
class InvalidMessageError(Exception):
    pass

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

        self.peer_endpoint = None
        self.pending_endpoint = None
        self.migration_counter = 0
        self.pending_migration_counter = None

        self.send_lock = threading.Lock()

        self.risk_monitor = RiskMonitor(
            weights=RISK_WEIGHTS
        )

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

        while True:
            while b"\n" not in self.buffer:
                chunk = self.sock.recv(4096)

                if not chunk:
                    self.close()
                    raise ConnectionError("Connection closed by peer")

                self.buffer += chunk

            line, self.buffer = self.buffer.split(b"\n", 1)

            try:
                message = json.loads(line.decode("utf-8"))

                if not isinstance(message, dict):
                    raise InvalidMessageError("Invalid message format")

                if self.session_key is not None:
                    if message.get("type") != "PROTECTED_MESSAGE":
                        self.risk_monitor.record_event("MALFORMED_MESSAGE")
                        raise InvalidMessageError(
                            "Unprotected message received during secure session"
                        )

                    sequence = message.get("sequence")

                    received_mac = message.get("mac")
                    encoded_ciphertext = message.get("ciphertext")

                    if (
                        not isinstance(sequence, int)
                        or isinstance(sequence, bool)
                        or not isinstance(received_mac, str)
                        or not isinstance(encoded_ciphertext, str)
                    ):
                        self.risk_monitor.record_event("MALFORMED_MESSAGE")
                        raise InvalidMessageError(
                            "Invalid protected message fields"
                        )

                    authenticated_data = {
                        key: value
                        for key, value in message.items()
                        if key != "mac"
                    }

                    try:
                        received_mac = base64.b64decode(
                            received_mac, validate=True
                        )
                        ciphertext = base64.b64decode(
                            encoded_ciphertext, validate=True
                        )
                    except (ValueError, TypeError):
                        self.risk_monitor.record_event("MALFORMED_MESSAGE")
                        raise InvalidMessageError(
                            "Invalid protected message encoding"
                        )

                    if not verify_hmac(
                        self.mac_key, authenticated_data, received_mac
                    ):
                        self.risk_monitor.record_event("INVALID_MAC")
                        raise InvalidMessageError(
                            "Message HMAC verification failed"
                        )

                    if message.get("session_id") != self.session_id:
                        self.risk_monitor.record_event("INVALID_SESSION_ID")
                        raise InvalidMessageError("Invalid session ID")

                    if sequence != self.receive_sequence:
                        self.risk_monitor.record_event("STALE_MESSAGE")
                        raise InvalidMessageError("Invalid sequence number")

                    try:
                        plaintext = decrypt_message(
                            self.session_key, sequence, ciphertext
                        )

                        message = json.loads(plaintext.decode("utf-8"))

                        if not isinstance(message, dict):
                            raise ValueError("Decrypted message is not an object")

                    except (ValueError, TypeError, UnicodeDecodeError):
                        self.risk_monitor.record_event("MALFORMED_MESSAGE")
                        raise InvalidMessageError(
                            "Invalid encrypted message contents"
                        )

                    timestamp = message.get("timestamp")

                    if (
                        not isinstance(timestamp, (int, float))
                        or isinstance(timestamp, bool)
                        or abs(time.time() - timestamp) > self.timestamp_window
                    ):
                        self.risk_monitor.record_event("STALE_MESSAGE")
                        raise InvalidMessageError(
                            "Message has an invalid or expired timestamp"
                        )

                    self.validate_receive_sequence(sequence)

                    return message

                timestamp = message.get("timestamp")

                if (
                    not isinstance(timestamp, (int, float))
                    or isinstance(timestamp, bool)
                    or abs(time.time() - timestamp) > self.timestamp_window
                ):
                    raise InvalidMessageError(
                        "Message has an invalid or expired timestamp"
                    )

                return message

            except InvalidMessageError as e:
                print(f"[!] Rejected message: {e}")
                continue

            except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
                self.risk_monitor.record_event("MALFORMED_MESSAGE")
                print("[!] Rejected malformed message.")
                continue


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

    def set_peer_endpoint(self, address, port):
        self.peer_endpoint = {
            "address": address,
            "port": port
        }

    def set_pending_endpoint(self, address, port, migration_counter):
        self.pending_endpoint = {
            "address": address,
            "port": port
        }
        self.pending_migration_counter = migration_counter

    def commit_pending_endpoint(self):
        if self.pending_endpoint is None:
            raise ValueError("No pending endpoint migration")

        self.peer_endpoint = self.pending_endpoint
        self.migration_counter = self.pending_migration_counter

        self.pending_endpoint = None
        self.pending_migration_counter = None

    def cancel_pending_endpoint(self):
        self.pending_endpoint = None
        self.pending_migration_counter = None

    def replace_socket(self, new_sock):
        old_sock = self.sock

        self.sock = new_sock
        self.buffer = b""
        self.closed = False

        try:
            old_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

        old_sock.close()

#!/usr/bin/env python3
"""Checks the security key in the emulator with python-fido2 (Yubico's FIDO library).

The library does the host side by itself: the CTAPHID framing, the U2F
commands, and the checks of the registration and login signatures. This file
only gives it a connection (64-byte reports over TCP instead of USB) and
plays the person: it "touches" by creating the approval file.

Run through tools/test_emulator.sh, which starts the emulator and sets
U2F_KEY_PORT and U2F_KEY_APPROVE.
"""
import hashlib, os, socket, sys, time

from cryptography import x509
from fido2.ctap import CtapError
from fido2.ctap1 import ApduError, Ctap1
from fido2.hid import CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor

PORT = int(os.environ.get("U2F_KEY_PORT", "7610"))
APPROVE = os.environ["U2F_KEY_APPROVE"]
WAITING, NOT_OURS = 0x6985, 0x6A80


class TcpConnection(CtapHidConnection):
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT))

    def read_packet(self):
        buf = b""
        while len(buf) < 64:
            chunk = self.s.recv(64 - len(buf))
            if not chunk:
                raise ConnectionError("the key closed the connection")
            buf += chunk
        return buf

    def write_packet(self, data):
        self.s.sendall(bytes(data).ljust(64, b"\0")[:64])

    def close(self):
        self.s.close()


def touch():
    open(APPROVE, "w").close()


def status_of(call):
    try:
        call()
    except ApduError as e:
        return e.code
    return 0x9000


def with_touch(call, what):
    """Ask, get "waiting", touch, ask until done."""
    code = status_of(call)
    assert code == WAITING, f"{what}: the first ask got 0x{code:04x}, not 'waiting for a touch'"
    # asking again without a touch changes nothing
    time.sleep(0.3)
    assert status_of(call) == WAITING, f"{what}: answered without a touch"
    touch()
    for _ in range(50):
        try:
            return call()
        except ApduError as e:
            assert e.code == WAITING, f"{what}: 0x{e.code:04x}"
            time.sleep(0.1)
    raise AssertionError(f"{what}: still waiting after the touch")


def main():
    descriptor = HidDescriptor(f"tcp:{PORT}", 0x1D50, 0x6197, 64, 64, "dabao security key (emulator)", None)
    device = CtapHidDevice(descriptor, TcpConnection())
    print(f"CTAPHID: version {device.version}, device {device.device_version}, capabilities {int(device.capabilities)}")
    assert int(device.capabilities) == 0, "no CBOR, no wink: a host must use U2F"
    assert device.ping(b"dabao" * 40) == b"dabao" * 40
    print("ok: ping, 200 bytes over several reports")
    try:
        device.call(0x10, b"\x04")  # CTAP2 authenticatorGetInfo
        raise AssertionError("a CBOR command was answered")
    except CtapError as e:
        assert e.code == CtapError.ERR.INVALID_COMMAND, e
    print("ok: CTAP2 (CBOR) is refused as an invalid command")

    u2f = Ctap1(device)
    assert u2f.get_version() == "U2F_V2"
    print("ok: version U2F_V2")

    app = hashlib.sha256(b"https://example.org").digest()
    other_app = hashlib.sha256(b"https://example.com").digest()

    # a stale approval, from before the request, must not count
    touch()
    challenge = hashlib.sha256(b"registration challenge").digest()
    reg = with_touch(lambda: u2f.register(challenge, app), "register")
    reg.verify(app, challenge)  # raises if the attestation signature is wrong
    cert = x509.load_der_x509_certificate(reg.certificate)
    print(f"ok: registered; attestation verifies; certificate: {cert.subject.rfc4514_string()}")
    assert len(reg.key_handle) == 64 and len(reg.public_key) == 65

    assert status_of(lambda: u2f.authenticate(challenge, app, reg.key_handle, check_only=True)) == WAITING
    assert status_of(lambda: u2f.authenticate(challenge, other_app, reg.key_handle, check_only=True)) == NOT_OURS
    bent = bytearray(reg.key_handle)
    bent[10] ^= 1
    assert status_of(lambda: u2f.authenticate(challenge, app, bytes(bent), check_only=True)) == NOT_OURS
    print("ok: the key handle is accepted for its site only, and not when altered")

    counters = []
    for i in range(3):
        challenge = hashlib.sha256(b"login %d" % i).digest()
        sig = with_touch(lambda: u2f.authenticate(challenge, app, reg.key_handle), f"login {i}")
        sig.verify(app, challenge, reg.public_key)  # raises if the signature is wrong
        assert sig.user_presence & 1
        counters.append(sig.counter)
    assert counters == sorted(set(counters)) and counters[0] > 0, counters
    print(f"ok: 3 logins, each after a touch, signatures verify, counters {counters}")

    # one touch approves one request
    challenge = hashlib.sha256(b"second use of a touch").digest()
    assert status_of(lambda: u2f.authenticate(challenge, app, reg.key_handle)) == WAITING
    print("ok: a used touch doesn't approve the next request")

    # no touch, no signature
    deadline = time.time() + 2
    while time.time() < deadline:
        assert status_of(lambda: u2f.authenticate(challenge, app, reg.key_handle)) == WAITING
        time.sleep(0.1)
    print("ok: no touch, no signature")

    reg2 = with_touch(lambda: u2f.register(challenge, app), "second registration")
    assert reg2.key_handle != reg.key_handle and reg2.public_key != reg.public_key
    print("ok: a second registration for the same site is a different key")
    print("emulator test passed")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAILED: {e}")
        sys.exit(1)

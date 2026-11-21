"""Secret lifecycle contract and system-backed adapters."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal, Protocol


class SecretStoreError(RuntimeError):
    """A secret lifecycle or store operation could not be completed."""


class SecretUnavailable(SecretStoreError):
    """The requested secret cannot be resolved."""


class SecretConflict(SecretStoreError):
    """The operation conflicts with a registered reference or version."""


@dataclass(frozen=True, slots=True)
class SecretRef:
    logical_key_id: str
    version: int
    kind: str
    fingerprint: str | None = None
    custody: Literal["local", "external"] = "local"

    def __post_init__(self) -> None:
        if (
            not isinstance(self.logical_key_id, str)
            or not self.logical_key_id.strip()
            or type(self.version) is not int
            or self.version < 1
            or not isinstance(self.kind, str)
            or not self.kind.strip()
            or self.custody not in ("local", "external")
        ):
            raise ValueError("invalid secret reference")
        if self.fingerprint is not None and (
            not isinstance(self.fingerprint, str) or not self.fingerprint.strip()
        ):
            raise ValueError("a public fingerprint must be nonempty")
        kind = self.kind.lower().replace("_", "-")
        if self.fingerprint is not None and any(
            marker in kind for marker in ("token", "psk", "pre-shared", "preshared", "password")
        ):
            raise ValueError("this reference kind has no public fingerprint")


class SecretStore(Protocol):
    def create(self, ref: SecretRef, *, size: int = 32) -> SecretRef: ...
    def put_pending(self, ref: SecretRef, value: bytes) -> SecretRef: ...
    def commit(self, ref: SecretRef) -> SecretRef: ...
    def get(self, ref: SecretRef) -> bytes: ...
    def revoke_local(self, ref: SecretRef) -> None: ...
    def enumerate_refs(self) -> tuple[SecretRef, ...]: ...


SecretStatus = Literal["pending", "active", "revoked"]


@dataclass(slots=True)
class _FakeRecord:
    ref: SecretRef
    status: SecretStatus
    value: bytes = field(repr=False)


class FakeSecretStore:
    """In-memory only, for synthetic lifecycle and recovery fixtures."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, int], _FakeRecord] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _key(ref: SecretRef) -> tuple[str, int]:
        return ref.logical_key_id, ref.version

    def _lookup(self, ref: SecretRef) -> _FakeRecord:
        if ref.custody != "local":
            raise SecretUnavailable("secret is in external custody")
        record = self._records.get(self._key(ref))
        if record is None or record.ref != ref:
            raise SecretUnavailable("secret reference could not be resolved")
        return record

    def create(self, ref: SecretRef, *, size: int = 32) -> SecretRef:
        if type(size) is not int or not 1 <= size <= 4096:
            raise ValueError("invalid synthetic secret size")
        if ref.custody != "local":
            raise SecretUnavailable("secret is in external custody")
        with self._lock:
            previous = self._records.get(self._key(ref))
            if previous is not None:
                if previous.ref != ref or previous.status == "revoked" or len(previous.value) != size:
                    raise SecretConflict("secret version already registered")
                return ref
            return self.put_pending(ref, secrets.token_bytes(size))

    def put_pending(self, ref: SecretRef, value: bytes) -> SecretRef:
        if ref.custody != "local":
            raise SecretUnavailable("secret is in external custody")
        if not isinstance(value, bytes) or not value:
            raise ValueError("secret material must be nonempty bytes")
        key = self._key(ref)
        with self._lock:
            previous = self._records.get(key)
            if previous is None:
                self._records[key] = _FakeRecord(ref, "pending", value)
            elif (
                previous.ref != ref
                or previous.status == "revoked"
                or not hmac.compare_digest(value, previous.value)
            ):
                raise SecretConflict("secret version already registered")
        return ref

    def commit(self, ref: SecretRef) -> SecretRef:
        with self._lock:
            record = self._lookup(ref)
            if record.status == "revoked":
                raise SecretConflict("revoked secret versions cannot be reactivated")
            record.status = "active"
        return ref

    def get(self, ref: SecretRef) -> bytes:
        with self._lock:
            record = self._lookup(ref)
            if record.status != "active":
                raise SecretUnavailable("secret version is not available for use")
            return record.value

    def revoke_local(self, ref: SecretRef) -> None:
        with self._lock:
            record = self._lookup(ref)
            record.status = "revoked"
            record.value = b""

    def enumerate_refs(self) -> tuple[SecretRef, ...]:
        with self._lock:
            return tuple(self._records[key].ref for key in sorted(self._records))

    def status(self, ref: SecretRef) -> SecretStatus:
        with self._lock:
            return self._lookup(ref).status


class _DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


class WindowsDpapiProtector:
    """User-scope DPAPI byte protection."""

    _UI_FORBIDDEN = 0x1

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise SecretUnavailable("Windows DPAPI is unavailable on this platform")
        try:
            crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        except OSError as exc:
            raise SecretUnavailable("Windows DPAPI could not be loaded") from exc

        self._protect = crypt32.CryptProtectData
        self._unprotect = crypt32.CryptUnprotectData
        blob = ctypes.POINTER(_DataBlob)
        self._protect.argtypes = (
            blob, wintypes.LPCWSTR, blob, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, blob
        )
        self._unprotect.argtypes = (
            blob, ctypes.POINTER(wintypes.LPWSTR), blob, ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, blob,
        )
        self._protect.restype = wintypes.BOOL
        self._unprotect.restype = wintypes.BOOL
        self._free = kernel32.LocalFree
        self._free.argtypes = (ctypes.c_void_p,)
        self._free.restype = ctypes.c_void_p

    def protect(self, value: bytes) -> bytes:
        return self._transform(value, self._protect)

    def unprotect(self, ciphertext: bytes) -> bytes:
        return self._transform(ciphertext, self._unprotect)

    def _transform(self, value: bytes, function) -> bytes:
        if not isinstance(value, bytes) or not 0 < len(value) <= 0xFFFFFFFF:
            raise ValueError("invalid DPAPI buffer")
        source_buffer = ctypes.create_string_buffer(value, len(value))
        source = _DataBlob(len(value), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
        destination = _DataBlob()
        try:
            if not function(
                ctypes.byref(source), None, None, None, None, self._UI_FORBIDDEN,
                ctypes.byref(destination),
            ):
                raise SecretUnavailable("Windows DPAPI operation failed")
            if not destination.data or not destination.size:
                raise SecretUnavailable("Windows DPAPI returned an empty buffer")
            return ctypes.string_at(destination.data, destination.size)
        finally:
            ctypes.memset(ctypes.addressof(source_buffer), 0, source.size)
            if destination.data:
                ctypes.memset(destination.data, 0, destination.size)
                self._free(destination.data)


@dataclass(frozen=True, slots=True)
class _Metadata:
    ref: SecretRef
    status: SecretStatus

    def encode(self) -> bytes:
        return json.dumps(
            {"format": 1, "ref": asdict(self.ref), "status": self.status}, sort_keys=True
        ).encode("ascii")

    @classmethod
    def decode(cls, data: bytes) -> _Metadata:
        try:
            document = json.loads(data)
            status = document["status"]
            if (
                type(document["format"]) is not int or document["format"] != 1
                or status not in ("pending", "active", "revoked")
                or set(document) != {"format", "ref", "status"}
            ):
                raise ValueError
            ref = SecretRef(**document["ref"])
            if ref.custody != "local":
                raise ValueError
            return cls(ref, status)
        except (KeyError, TypeError, ValueError):
            raise SecretUnavailable("secret metadata could not be verified") from None


def _address(ref: SecretRef) -> str:
    identity = json.dumps([ref.logical_key_id, ref.version], separators=(",", ":"))
    return hashlib.sha256(identity.encode("ascii")).hexdigest()


class _NativeRecords(Protocol):
    def locked(self) -> AbstractContextManager[None]: ...
    def metadata(self, address: str) -> _Metadata | None: ...
    def value(self, address: str) -> bytes: ...
    def save(self, record: _Metadata, value: bytes | None = None) -> None: ...
    def records(self) -> Iterable[_Metadata]: ...


class _NativeSecretStore:
    def __init__(self, records: _NativeRecords) -> None:
        self._records = records

    @staticmethod
    def _require_local(ref: SecretRef) -> None:
        if ref.custody != "local":
            raise SecretUnavailable("secret is in external custody")

    def _lookup(self, ref: SecretRef) -> _Metadata:
        self._require_local(ref)
        record = self._records.metadata(_address(ref))
        if record is None or record.ref != ref:
            raise SecretUnavailable("secret reference could not be resolved")
        return record

    def create(self, ref: SecretRef, *, size: int = 32) -> SecretRef:
        if type(size) is not int or not 1 <= size <= 4096:
            raise ValueError("invalid secret size")
        self._require_local(ref)
        with self._records.locked():
            address = _address(ref)
            previous = self._records.metadata(address)
            if previous is None:
                self._records.save(_Metadata(ref, "pending"), secrets.token_bytes(size))
            elif (
                previous.ref != ref or previous.status == "revoked"
                or len(self._records.value(address)) != size
            ):
                raise SecretConflict("secret version already registered")
        return ref

    def put_pending(self, ref: SecretRef, value: bytes) -> SecretRef:
        self._require_local(ref)
        if not isinstance(value, bytes) or not value:
            raise ValueError("secret material must be nonempty bytes")
        with self._records.locked():
            address = _address(ref)
            previous = self._records.metadata(address)
            if previous is None:
                self._records.save(_Metadata(ref, "pending"), value)
            elif (
                previous.ref != ref or previous.status == "revoked"
                or not hmac.compare_digest(value, self._records.value(address))
            ):
                raise SecretConflict("secret version already registered")
        return ref

    def commit(self, ref: SecretRef) -> SecretRef:
        with self._records.locked():
            existing = self._lookup(ref)
            if existing.status == "revoked":
                raise SecretConflict("revoked secret versions cannot be reactivated")
            if existing.status == "pending":
                self._records.value(_address(ref))
                self._records.save(_Metadata(ref, "active"))
        return ref

    def get(self, ref: SecretRef) -> bytes:
        with self._records.locked():
            if self._lookup(ref).status != "active":
                raise SecretUnavailable("secret version is not available for use")
            return self._records.value(_address(ref))

    def revoke_local(self, ref: SecretRef) -> None:
        with self._records.locked():
            if self._lookup(ref).status != "revoked":
                self._records.save(_Metadata(ref, "revoked"), b"")

    def enumerate_refs(self) -> tuple[SecretRef, ...]:
        with self._records.locked():
            return tuple(sorted(
                (record.ref for record in self._records.records()),
                key=lambda ref: (ref.logical_key_id, ref.version),
            ))

    def status(self, ref: SecretRef) -> SecretStatus:
        with self._records.locked():
            return self._lookup(ref).status


@contextmanager
def _native_lock(path: Path) -> Iterator[None]:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags, 0o600), "r+b") as handle:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
    except OSError:
        raise SecretUnavailable("secret store filesystem operation failed or store is busy") from None


class _WindowsDirectory:
    # CPython 3.12.4+ creates mode 0700 Windows directories with this protected DACL.
    _PRIVATE_ACES = ["A;OICI;FA;;;BA)", "A;OICI;FA;;;OW)", "A;OICI;FA;;;SY)"]
    _DACL_SECURITY_INFORMATION = 0x4

    def __init__(self, directory: Path) -> None:
        self.path = directory.absolute()
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        drive_type = kernel32.GetDriveTypeW
        drive_type.argtypes = (wintypes.LPCWSTR,)
        drive_type.restype = wintypes.UINT
        if self.path.drive.startswith("\\\\") or drive_type(self.path.anchor) != 3:
            raise SecretUnavailable("Windows secret store requires a local directory")
        advapi = ctypes.WinDLL("advapi32.dll", use_last_error=True)
        self._read = advapi.GetFileSecurityW
        self._read.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        )
        self._read.restype = wintypes.BOOL
        self._format = advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW
        self._format.argtypes = (
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR),
            ctypes.c_void_p,
        )
        self._format.restype = wintypes.BOOL
        self._free = kernel32.LocalFree
        self._free.argtypes = (ctypes.c_void_p,)
        self._free.restype = ctypes.c_void_p
        try:
            self.path.mkdir(mode=0o700, exist_ok=True)
            self.require_private()
        except OSError:
            raise SecretUnavailable("Windows secret store directory could not be opened") from None

    def require_private(self) -> None:
        for directory in (self.path, *self.path.parents):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise SecretUnavailable("Windows secret store path must contain ordinary directories")
        size = wintypes.DWORD()
        flag = self._DACL_SECURITY_INFORMATION
        self._read(str(self.path), flag, None, 0, ctypes.byref(size))
        if not size.value:
            raise SecretUnavailable("Windows secret store ACL could not be read")
        descriptor = ctypes.create_string_buffer(size.value)
        if not self._read(str(self.path), flag, descriptor, size.value, ctypes.byref(size)):
            raise SecretUnavailable("Windows secret store ACL could not be read")
        rendered = wintypes.LPWSTR()
        if not self._format(descriptor, 1, flag, ctypes.byref(rendered), None):
            raise SecretUnavailable("Windows secret store ACL could not be verified")
        try:
            control, *entries = (rendered.value or "").split("(")
            if control != "D:P" or sorted(entries) != self._PRIVATE_ACES:
                raise SecretUnavailable("Windows secret store directory does not have its private ACL")
        finally:
            self._free(rendered)

    @staticmethod
    def check_file(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise SecretUnavailable("Windows secret store requires ordinary files")


class _DpapiRecords:
    def __init__(self, directory: Path) -> None:
        self._dpapi = WindowsDpapiProtector()
        self._directory = _WindowsDirectory(directory)

    @contextmanager
    def locked(self) -> Iterator[None]:
        lock = self._directory.path / ".lock"
        try:
            self._directory.require_private()
            self._directory.check_file(lock)
        except OSError:
            raise SecretUnavailable("Windows secret store directory could not be verified") from None
        with _native_lock(lock):
            yield

    def _path(self, address: str) -> Path:
        return self._directory.path / (address + ".dpapi")

    def _read(self, address: str) -> tuple[_Metadata, bytes] | None:
        path = self._path(address)
        self._directory.check_file(path)
        try:
            blob = path.read_bytes()
        except FileNotFoundError:
            return None
        header_end = 4 + int.from_bytes(blob[:4], "little")
        if not 4 < header_end <= len(blob):
            raise SecretUnavailable("DPAPI record could not be verified")
        metadata = self._dpapi.unprotect(blob[4:header_end])
        ciphertext = blob[header_end:]
        digest = hashlib.sha256(ciphertext).digest()
        record = _Metadata.decode(metadata[32:])
        if (
            not hmac.compare_digest(metadata[:32], digest)
            or _address(record.ref) != address
            or (record.status == "revoked") != (not ciphertext)
        ):
            raise SecretUnavailable("DPAPI record could not be verified")
        return record, ciphertext

    def metadata(self, address: str) -> _Metadata | None:
        result = self._read(address)
        return result[0] if result is not None else None

    def value(self, address: str) -> bytes:
        result = self._read(address)
        if result is None or not result[1]:
            raise SecretUnavailable("DPAPI secret could not be resolved")
        return self._dpapi.unprotect(result[1])

    def save(self, record: _Metadata, value: bytes | None = None) -> None:
        address = _address(record.ref)
        if value is None:
            current = self._read(address)
            if current is None:
                raise SecretUnavailable("DPAPI secret could not be resolved")
            ciphertext = current[1]
        else:
            ciphertext = self._dpapi.protect(value) if value else b""
        header = self._dpapi.protect(hashlib.sha256(ciphertext).digest() + record.encode())
        with tempfile.NamedTemporaryFile(dir=self._directory.path, delete=False) as handle:
            temporary = Path(handle.name)
            try:
                handle.write(len(header).to_bytes(4, "little"))
                handle.write(header)
                handle.write(ciphertext)
                handle.flush()
                os.fsync(handle.fileno())
                handle.close()
                os.replace(temporary, self._path(address))
            finally:
                handle.close()
                temporary.unlink(missing_ok=True)

    def records(self) -> Iterable[_Metadata]:
        for path in self._directory.path.glob("*.dpapi"):
            address = path.stem
            if len(address) != 64 or any(character not in "0123456789abcdef" for character in address):
                raise SecretUnavailable("invalid DPAPI record address")
            record = self.metadata(address)
            if record is None:
                raise SecretUnavailable("DPAPI secret disappeared during enumeration")
            yield record


class WindowsDpapiSecretStore(_NativeSecretStore):
    """User-scope DPAPI records in a local directory with a protected DACL."""

    def __init__(self, directory: Path) -> None:
        super().__init__(_DpapiRecords(Path(directory)))


def open_windows_dpapi_store(directory: Path | None = None) -> SecretStore:
    if directory is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise SecretUnavailable("Windows local application data is unavailable")
        directory = Path(local_app_data) / "PersonalVPNManager-secrets"
    return WindowsDpapiSecretStore(directory)


_MAC_SERVICE = "org.personalvpnmanager.secrets.v1"
_MAC_USER_INTERACTION_LOCK = threading.RLock()
_UTF8 = 0x08000100
_KeychainAttributes = dict[str, bytes | str | int]


def _native_function(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _MacKeychain:
    """Call Security.framework in-process, with file-based keychain semantics."""

    _ITEM_NOT_FOUND = -25300
    _DUPLICATE_ITEM = -25299
    _UNLOCKED = 1

    def __init__(self, service: str) -> None:
        self._service = service
        try:
            self._bind()
        except (OSError, AttributeError, ValueError):
            raise SecretUnavailable("macOS Keychain APIs could not be loaded") from None

    def _bind(self) -> None:
        base = "/System/Library/Frameworks/"
        security = ctypes.CDLL(base + "Security.framework/Security")
        foundation = ctypes.CDLL(base + "CoreFoundation.framework/CoreFoundation")
        cf = ctypes.c_void_p
        output = ctypes.POINTER(cf)
        index = ctypes.c_long
        boolean = ctypes.c_ubyte
        os_status = ctypes.c_int32
        self._release = _native_function(foundation, "CFRelease", None, cf)
        self._type = _native_function(foundation, "CFGetTypeID", ctypes.c_ulong, cf)
        self._data_type = _native_function(foundation, "CFDataGetTypeID", ctypes.c_ulong)()
        self._dict_type = _native_function(foundation, "CFDictionaryGetTypeID", ctypes.c_ulong)()
        self._array_type = _native_function(foundation, "CFArrayGetTypeID", ctypes.c_ulong)()
        self._string_type = _native_function(foundation, "CFStringGetTypeID", ctypes.c_ulong)()
        self._string = _native_function(
            foundation, "CFStringCreateWithBytes", cf, cf, ctypes.c_char_p, index,
            ctypes.c_uint32, boolean,
        )
        self._string_value = _native_function(
            foundation, "CFStringGetCString", boolean, cf, cf, index, ctypes.c_uint32
        )
        self._data = _native_function(foundation, "CFDataCreate", cf, cf, ctypes.c_char_p, index)
        self._data_length = _native_function(foundation, "CFDataGetLength", index, cf)
        self._data_ptr = _native_function(foundation, "CFDataGetBytePtr", cf, cf)
        self._dict = _native_function(
            foundation, "CFDictionaryCreate", cf, cf, output, output, index, cf, cf,
        )
        self._dict_get = _native_function(foundation, "CFDictionaryGetValue", cf, cf, cf)
        self._array = _native_function(foundation, "CFArrayCreate", cf, cf, output, index, cf)
        self._array_size = _native_function(foundation, "CFArrayGetCount", index, cf)
        self._array_item = _native_function(foundation, "CFArrayGetValueAtIndex", cf, cf, index)
        self._dict_keys = ctypes.byref(ctypes.c_byte.in_dll(foundation, "kCFTypeDictionaryKeyCallBacks"))
        self._dict_values = ctypes.byref(ctypes.c_byte.in_dll(foundation, "kCFTypeDictionaryValueCallBacks"))
        self._array_values = ctypes.byref(ctypes.c_byte.in_dll(foundation, "kCFTypeArrayCallBacks"))
        self._true = cf.in_dll(foundation, "kCFBooleanTrue").value
        self._default = _native_function(security, "SecKeychainCopyDefault", os_status, output)
        self._status = _native_function(
            security, "SecKeychainGetStatus", os_status, cf, ctypes.POINTER(ctypes.c_uint32)
        )
        self._get_ui = _native_function(
            security, "SecKeychainGetUserInteractionAllowed", os_status, ctypes.POINTER(boolean)
        )
        self._set_ui = _native_function(
            security, "SecKeychainSetUserInteractionAllowed", os_status, boolean
        )
        self._copy = _native_function(security, "SecItemCopyMatching", os_status, cf, output)
        self._add = _native_function(security, "SecItemAdd", os_status, cf, output)
        self._update = _native_function(security, "SecItemUpdate", os_status, cf, cf)
        self._keys = {
            name: cf.in_dll(security, "kSec" + name).value for name in (
                "Class", "ClassGenericPassword", "AttrService", "AttrAccount", "AttrGeneric",
                "ValueData", "MatchSearchList", "MatchLimit", "MatchLimitAll",
                "ReturnAttributes", "ReturnData", "UseKeychain",
            )
        }

    @staticmethod
    def _check(status: int) -> None:
        if status == _MacKeychain._DUPLICATE_ITEM:
            raise SecretConflict("Keychain secret version already registered")
        if status:
            raise SecretUnavailable(f"macOS Keychain operation failed ({status})")

    def _owned(self, stack: ExitStack, pointer: int | None) -> int:
        if not pointer:
            raise SecretUnavailable("macOS Keychain returned an invalid object")
        stack.callback(self._release, pointer)
        return pointer

    def _dictionary(self, stack: ExitStack, attributes: _KeychainAttributes) -> int:
        pointer_array = ctypes.c_void_p * len(attributes)
        keys = pointer_array(*(self._keys[name] for name in attributes))
        values = []
        for value in attributes.values():
            if isinstance(value, str):
                data = value.encode("utf-8")
                value = self._owned(stack, self._string(None, data, len(data), _UTF8, 0))
            elif isinstance(value, bytes):
                value = self._owned(stack, self._data(None, value, len(value)))
            values.append(value)
        return self._owned(stack, self._dict(
            None, keys, pointer_array(*values), len(attributes), self._dict_keys, self._dict_values
        ))

    def _query(self, stack: ExitStack, keychain: int, account: str | None) -> _KeychainAttributes:
        search_list = self._owned(
            stack, self._array(None, (ctypes.c_void_p * 1)(keychain), 1, self._array_values)
        )
        attributes: _KeychainAttributes = {
            "Class": self._keys["ClassGenericPassword"],
            "AttrService": self._service,
            "MatchSearchList": search_list,
        }
        if account is not None:
            attributes["AttrAccount"] = account
        return attributes

    @contextmanager
    def session(self) -> Iterator[int]:
        # This switch controls the file-based keychain's interaction for the process.
        with _MAC_USER_INTERACTION_LOCK, ExitStack() as stack:
            allowed = ctypes.c_ubyte()
            self._check(self._get_ui(ctypes.byref(allowed)))
            self._check(self._set_ui(0))
            try:
                output = ctypes.c_void_p()
                self._check(self._default(ctypes.byref(output)))
                keychain = self._owned(stack, output.value)
                status = ctypes.c_uint32()
                self._check(self._status(keychain, ctypes.byref(status)))
                if not status.value & self._UNLOCKED:
                    raise SecretUnavailable("macOS Keychain is locked")
                yield keychain
            finally:
                self._check(self._set_ui(allowed.value))

    def _copy_matching(self, stack: ExitStack, attributes: _KeychainAttributes) -> int | None:
        output = ctypes.c_void_p()
        status = self._copy(self._dictionary(stack, attributes), ctypes.byref(output))
        if status == self._ITEM_NOT_FOUND:
            return None
        self._check(status)
        return self._owned(stack, output.value)

    def _read_data(self, pointer: int | None) -> bytes:
        if not pointer or self._type(pointer) != self._data_type:
            raise SecretUnavailable("macOS Keychain returned unexpected data")
        length = self._data_length(pointer)
        return ctypes.string_at(self._data_ptr(pointer), length) if length else b""

    def attributes(self, keychain: int, account: str | None) -> list[tuple[str, bytes]]:
        with ExitStack() as stack:
            query = self._query(stack, keychain, account)
            query["ReturnAttributes"] = self._true
            if account is None:
                query["MatchLimit"] = self._keys["MatchLimitAll"]
            result = self._copy_matching(stack, query)
            if result is None:
                return []
            if account is None:
                if self._type(result) != self._array_type:
                    raise SecretUnavailable("macOS Keychain returned unexpected items")
                items = (self._array_item(result, index) for index in range(self._array_size(result)))
            else:
                items = iter((result,))
            return [self._decode_attributes(item) for item in items]

    def _decode_attributes(self, item: int) -> tuple[str, bytes]:
        if not item or self._type(item) != self._dict_type:
            raise SecretUnavailable("macOS Keychain returned unexpected attributes")
        account = self._dict_get(item, self._keys["AttrAccount"])
        if not account or self._type(account) != self._string_type:
            raise SecretUnavailable("macOS Keychain returned an invalid account")
        buffer = ctypes.create_string_buffer(65)
        if not self._string_value(account, buffer, len(buffer), _UTF8):
            raise SecretUnavailable("macOS Keychain returned an invalid account")
        data = self._read_data(self._dict_get(item, self._keys["AttrGeneric"]))
        return buffer.value.decode("utf-8"), data

    def value(self, keychain: int, account: str) -> bytes:
        with ExitStack() as stack:
            query = self._query(stack, keychain, account)
            query["ReturnData"] = self._true
            return self._read_data(self._copy_matching(stack, query))

    def save(
        self, keychain: int, account: str, metadata: bytes, value: bytes | None, *, create: bool
    ) -> None:
        with ExitStack() as stack:
            changes: _KeychainAttributes = {"AttrGeneric": metadata}
            if value is not None:
                changes["ValueData"] = value
            if create:
                self._check(self._add(self._dictionary(stack, {
                    **changes, "Class": self._keys["ClassGenericPassword"],
                    "AttrService": self._service, "AttrAccount": account, "UseKeychain": keychain,
                }), None))
            else:
                query = self._dictionary(stack, self._query(stack, keychain, account))
                self._check(self._update(query, self._dictionary(stack, changes)))


class _KeychainRecords:
    def __init__(self, keychain: _MacKeychain, directory: Path) -> None:
        self._api = keychain
        self._directory = directory
        self._keychain: int | None = None

    @contextmanager
    def locked(self) -> Iterator[None]:
        with _MAC_USER_INTERACTION_LOCK:
            try:
                self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                info = self._directory.lstat()
                if (
                    not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) & 0o077
                ):
                    raise SecretUnavailable("macOS Keychain lock directory is not private")
            except OSError:
                raise SecretUnavailable("macOS Keychain lock directory is unavailable") from None
            with _native_lock(self._directory / ".lock"), self._api.session() as keychain:
                self._keychain = keychain
                try:
                    yield
                finally:
                    self._keychain = None

    def _current(self) -> int:
        if self._keychain is None:
            raise SecretUnavailable("macOS Keychain session is unavailable")
        return self._keychain

    @staticmethod
    def _decode(address: str, metadata: bytes) -> _Metadata:
        record = _Metadata.decode(metadata)
        if _address(record.ref) != address:
            raise SecretUnavailable("macOS Keychain secret address could not be verified")
        return record

    def metadata(self, address: str) -> _Metadata | None:
        attributes = self._api.attributes(self._current(), address)
        if not attributes:
            return None
        if len(attributes) != 1:
            raise SecretUnavailable("macOS Keychain returned multiple items for one account")
        [(account, metadata)] = attributes
        if account != address:
            raise SecretUnavailable("macOS Keychain secret address could not be verified")
        return self._decode(account, metadata)

    def value(self, address: str) -> bytes:
        value = self._api.value(self._current(), address)
        if not value:
            raise SecretUnavailable("macOS Keychain secret is empty")
        return value

    def save(self, record: _Metadata, value: bytes | None = None) -> None:
        # A nonempty replacement keeps the native update distinct from omitting the value.
        if record.status == "revoked":
            value = b"\x00"
        self._api.save(
            self._current(), _address(record.ref), record.encode(), value,
            create=record.status == "pending",
        )

    def records(self) -> Iterable[_Metadata]:
        for account, metadata in self._api.attributes(self._current(), None):
            yield self._decode(account, metadata)


def open_macos_keychain_store() -> SecretStore:
    if sys.platform != "darwin":
        raise SecretUnavailable("macOS Keychain storage is unavailable on this platform")
    lock_directory = Path.home() / "Library" / "Application Support" / "PersonalVPNManager-secrets"
    return _NativeSecretStore(_KeychainRecords(_MacKeychain(_MAC_SERVICE), lock_directory))

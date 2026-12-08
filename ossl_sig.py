"""Pembungkus ctypes minimal untuk tanda tangan EVP OpenSSL (SLH-DSA, ML-DSA, ECDSA).

Dipakai karena pustaka `cryptography` 50.0.1 belum mengekspos SLH-DSA (FIPS 205).
Memanggil libcrypto secara langsung: EVP_PKEY_Q_keygen, EVP_DigestSignInit_ex/EVP_DigestSign,
EVP_DigestVerifyInit_ex/EVP_DigestVerify (mode pure, konteks kosong, setelan bawaan OpenSSL).
"""
import ctypes, os
from cryptography.exceptions import InvalidSignature

LIBCRYPTO = os.environ.get(
    "OSSL_LIBCRYPTO",
    "/nix/store/8dj39rr9xp8qpl3myqj8i04a8pwhyl60-openssl-3.6.1/lib/libcrypto.so.3")
L = ctypes.CDLL(LIBCRYPTO)
vp, cp, sz = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t

L.OpenSSL_version.restype = cp
L.OpenSSL_version.argtypes = [ctypes.c_int]
L.EVP_PKEY_Q_keygen.restype = vp
L.EVP_PKEY_free.argtypes = [vp]
L.EVP_PKEY_get_size.argtypes = [vp]
L.EVP_PKEY_get_raw_public_key.argtypes = [vp, cp, ctypes.POINTER(sz)]
L.EVP_PKEY_new_raw_public_key_ex.restype = vp
L.EVP_PKEY_new_raw_public_key_ex.argtypes = [vp, cp, cp, cp, sz]
L.EVP_PKEY_get1_encoded_public_key.argtypes = [vp, ctypes.POINTER(ctypes.c_void_p)]
L.EVP_MD_CTX_new.restype = vp
L.EVP_MD_CTX_free.argtypes = [vp]
L.EVP_DigestSignInit_ex.argtypes = [vp, vp, cp, vp, cp, vp, vp]
L.EVP_DigestSign.argtypes = [vp, cp, ctypes.POINTER(sz), cp, sz]
L.EVP_DigestVerifyInit_ex.argtypes = [vp, vp, cp, vp, cp, vp, vp]
L.EVP_DigestVerify.argtypes = [vp, cp, sz, cp, sz]
L.ERR_clear_error.argtypes = []

VERSION = L.OpenSSL_version(0).decode()


class _Key:
    def __init__(self, ptr, alg, md):
        self.ptr, self.alg, self.md = ptr, alg, md
        self.maxsig = L.EVP_PKEY_get_size(ptr)
        self._buf = ctypes.create_string_buffer(self.maxsig)

    def __del__(self):
        try:
            L.EVP_PKEY_free(self.ptr)
        except Exception:
            pass


class PrivateKey(_Key):
    def sign(self, msg: bytes) -> bytes:
        ctx = L.EVP_MD_CTX_new()
        try:
            if L.EVP_DigestSignInit_ex(ctx, None, self.md, None, None, self.ptr, None) != 1:
                raise RuntimeError("DigestSignInit gagal")
            n = sz(self.maxsig)
            if L.EVP_DigestSign(ctx, self._buf, ctypes.byref(n), msg, len(msg)) != 1:
                raise RuntimeError("DigestSign gagal")
            return self._buf.raw[:n.value]
        finally:
            L.EVP_MD_CTX_free(ctx)

    def public_bytes_raw(self) -> bytes:
        if self.alg.startswith("EC"):
            raise NotImplementedError("ukuran kunci publik ECDSA diambil dari pustaka cryptography")
        n = sz(0)
        L.EVP_PKEY_get_raw_public_key(self.ptr, None, ctypes.byref(n))
        b = ctypes.create_string_buffer(n.value)
        L.EVP_PKEY_get_raw_public_key(self.ptr, b, ctypes.byref(n))
        return b.raw[:n.value]

    def public_key(self):
        if self.alg.startswith("EC"):
            # untuk ECDSA cukup pakai objek kunci yang sama (verifikasi hanya memakai bagian publik)
            return PublicKey(self.ptr, self.alg, self.md, owner=self)
        raw = self.public_bytes_raw()
        ptr = L.EVP_PKEY_new_raw_public_key_ex(None, self.alg.encode(), None, raw, len(raw))
        if not ptr:
            raise RuntimeError("impor kunci publik gagal")
        return PublicKey(ptr, self.alg, self.md)


class PublicKey(_Key):
    def __init__(self, ptr, alg, md, owner=None):
        super().__init__(ptr, alg, md)
        self._owner = owner  # menjaga pointer tetap hidup bila dibagi dengan kunci privat

    def __del__(self):
        if self._owner is None:
            super().__del__()

    def verify(self, sig: bytes, msg: bytes) -> None:
        ctx = L.EVP_MD_CTX_new()
        try:
            if L.EVP_DigestVerifyInit_ex(ctx, None, self.md, None, None, self.ptr, None) != 1:
                raise RuntimeError("DigestVerifyInit gagal")
            r = L.EVP_DigestVerify(ctx, sig, len(sig), msg, len(msg))
            if r != 1:
                L.ERR_clear_error()
                raise InvalidSignature()
        finally:
            L.EVP_MD_CTX_free(ctx)


L.EVP_PKEY_get_raw_private_key.argtypes = [vp, cp, ctypes.POINTER(sz)]
L.EVP_PKEY_new_raw_private_key_ex.restype = vp
L.EVP_PKEY_new_raw_private_key_ex.argtypes = [vp, cp, cp, cp, sz]


def private_bytes_raw(key: PrivateKey) -> bytes:
    n = sz(0)
    L.EVP_PKEY_get_raw_private_key(key.ptr, None, ctypes.byref(n))
    b = ctypes.create_string_buffer(n.value)
    if L.EVP_PKEY_get_raw_private_key(key.ptr, b, ctypes.byref(n)) != 1:
        raise RuntimeError("ekspor kunci privat gagal")
    return b.raw[:n.value]


def load_private(alg: str, raw: bytes) -> PrivateKey:
    ptr = L.EVP_PKEY_new_raw_private_key_ex(None, alg.encode(), None, raw, len(raw))
    if not ptr:
        raise RuntimeError("impor kunci privat gagal")
    return PrivateKey(ptr, alg, None)


def generate(alg: str) -> PrivateKey:
    """alg: 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHA2-128f', 'ML-DSA-44', atau 'EC-P256'."""
    if alg == "EC-P256":
        f = L.EVP_PKEY_Q_keygen
        f.argtypes = [vp, cp, cp, cp]
        ptr = f(None, None, b"EC", b"P-256")
        md = b"SHA256"
    else:
        f = L.EVP_PKEY_Q_keygen
        f.argtypes = [vp, cp, cp]
        ptr = f(None, None, alg.encode())
        md = None
    if not ptr:
        raise RuntimeError(f"keygen {alg} gagal")
    return PrivateKey(ptr, alg, md)

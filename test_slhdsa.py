"""Uji kebenaran pembungkus SLH-DSA (dan pembanding ML-DSA/ECDSA) pada libcrypto OpenSSL.
Memeriksa: tanda tangan sah diterima, pesan/tanda tangan/kunci yang dimodifikasi ditolak,
ukuran sesuai FIPS 204/205, serta interoperabilitas ML-DSA-44 dengan pustaka cryptography.
"""
import time, statistics, random
import ossl_sig as O
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

EXPECT = {"SLH-DSA-SHA2-128s": (32, 7856), "SLH-DSA-SHA2-128f": (32, 17088), "ML-DSA-44": (1312, 2420)}
rng = random.Random(20261122)


def rejects(pk, s, m):
    try:
        pk.verify(s, m); return False
    except InvalidSignature:
        return True


print("libcrypto:", O.VERSION)
for alg, (pkb, sgb) in EXPECT.items():
    sk = O.generate(alg); pk = sk.public_key(); other = O.generate(alg).public_key()
    ok = rej_m = rej_s = rej_k = 0; N = 20 if "128s" in alg else 50
    for i in range(N):
        m = bytes(rng.randrange(256) for _ in range(1250))
        s = sk.sign(m)
        assert len(s) == sgb, (alg, len(s))
        pk.verify(s, m); ok += 1
        m2 = bytearray(m); m2[rng.randrange(len(m2))] ^= 1
        rej_m += rejects(pk, s, bytes(m2))
        s2 = bytearray(s); s2[rng.randrange(len(s2))] ^= 1 << rng.randrange(8)
        rej_s += rejects(pk, bytes(s2), m)
        rej_k += rejects(other, s, m)
    assert len(sk.public_bytes_raw()) == pkb
    print(f"{alg:18s} pk={pkb} B sig={sgb} B  sah={ok}/{N}  tolak(pesan)={rej_m}/{N} "
          f"tolak(sig)={rej_s}/{N} tolak(kunci)={rej_k}/{N}")
    assert ok == rej_m == rej_s == rej_k == N

# interoperabilitas: kunci ML-DSA-44 dari ctypes diverifikasi oleh cryptography (OpenSSL 4.0.2), dan sebaliknya
sk = O.generate("ML-DSA-44"); m = b'{"x":1}' * 100; s = sk.sign(m)
mldsa.MLDSA44PublicKey.from_public_bytes(sk.public_bytes_raw()).verify(s, m)
sk2 = mldsa.MLDSA44PrivateKey.generate(); s2 = sk2.sign(m)
pk2 = O.PublicKey(O.L.EVP_PKEY_new_raw_public_key_ex(None, b"ML-DSA-44", None,
                                                     sk2.public_key().public_bytes_raw(), 1312), "ML-DSA-44", None)
pk2.verify(s2, m)
print("interoperabilitas ML-DSA-44 ctypes(OpenSSL 3.6.1) <-> cryptography(OpenSSL 4.0.2): OK")

# waktu kasar
for alg in EXPECT:
    sk = O.generate(alg); pk = sk.public_key(); m = b"a" * 1250
    n = 10 if "128s" in alg else 100
    ts = []; tv = []; tk = []
    for _ in range(n):
        t = time.perf_counter_ns(); s = sk.sign(m); ts.append(time.perf_counter_ns() - t)
        t = time.perf_counter_ns(); pk.verify(s, m); tv.append(time.perf_counter_ns() - t)
    for _ in range(max(3, n // 10)):
        t = time.perf_counter_ns(); O.generate(alg); tk.append(time.perf_counter_ns() - t)
    print(f"{alg:18s} keygen {statistics.median(tk)/1e3:9.1f} us  sign {statistics.median(ts)/1e3:10.1f} us"
          f"  verify {statistics.median(tv)/1e3:8.1f} us")
print("SEMUA UJI LULUS")

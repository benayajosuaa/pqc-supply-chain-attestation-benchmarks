"""Eksperimen migrasi tanda tangan atestasi rantai pasok perangkat lunak:
ECDSA P-256 -> ML-DSA-44 dan SLH-DSA-SHA2-128s/128f.

Data  : in-toto Statement v1 + predikat SLSA Provenance v1 (sintetis, deterministik, SEED=20261122),
        dikanonisasi dengan JCS (RFC 8785) dan dibungkus amplop bergaya DSSE (payload Base64).
Mode  : 'iso'  -> alg/kid di luar byte yang ditandatangani (prototipe lama, DSSE murni);
        'prot' -> protected header (alg, kid, typ, pqc_required, [legacy], [batch]) ikut ditandatangani
                  melalui PAE-PH: "DSSEv1-PH" SP len(H) SP H SP len(T) SP T SP len(P) SP P.
Backend: pyca/cryptography 50.0.1 (OpenSSL 4.0.2 terbundel) untuk ECDSA & ML-DSA-44;
         libcrypto OpenSSL 3.6.1 via ctypes (ossl_sig.py) untuk SLH-DSA (belum diekspos cryptography).
Pemakaian: python3 bench_migrasi_supply_chain.py e1 e2 e3 e4 e5 e_batch e6
Semua hasil digabung ke hasil_eksperimen_v2.json.
"""
import json, os, sys, time, random, statistics, platform, base64, hashlib, math, binascii, pickle
import cbor2
import cryptography
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl import backend
import ossl_sig as O

SEED = 20261122
pc = time.perf_counter_ns
HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "hasil_eksperimen_v2.json")
CACHE = os.path.join(HERE, "cache")
os.makedirs(CACHE, exist_ok=True)
OUT = {}


def R(tag):
    """RNG deterministik per eksperimen (tidak bergantung urutan eksekusi)."""
    return random.Random(f"{SEED}:{tag}")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)

# ============================================================== data (Opsi A)
ORG = ["bank-inti", "spbe-identitas", "pajak-daring", "rekam-kesehatan", "pembayaran-qris",
       "registri-paket", "portal-layanan", "gerbang-api"]
COMP = ["auth-service", "ledger", "payment-api", "frontend", "worker", "scheduler", "notifier",
        "audit-log", "sdk", "cli"]
ECO = ["pypi", "npm", "maven", "golang", "cargo"]
LIBS = ["requests", "urllib3", "lodash", "express", "jackson-databind", "netty", "x-crypto", "serde",
        "tokio", "protobuf", "grpc", "zlib", "openssl", "log4j-core", "spring-core"]
SIZES = ["kecil", "sedang", "besar"]
NDEPS = {"kecil": None, "sedang": 4, "besar": 62}   # None = provenance minimal (tanpa dependensi/metadata)
PT_S = "application/vnd.in-toto+json"
PT = PT_S.encode()


def hexd(rng, n):
    return "%0*x" % (n, rng.getrandbits(4 * n))


def make_stmt(i, size, rng):
    org, comp = rng.choice(ORG), rng.choice(COMP)
    ver = f"{rng.randint(1, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 99)}"
    repo = f"https://git.contoh.go.id/{org}/{comp}"
    bdef = {"buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": f"refs/tags/v{ver}", "repository": repo,
                                                "path": ".ci/release.yml"}}}
    run = {"builder": {"id": "https://ci.contoh.go.id/runner/v2"}}
    if NDEPS[size] is not None:
        deps = [{"uri": f"git+{repo}@refs/tags/v{ver}", "digest": {"gitCommit": hexd(rng, 40)}}]
        for _ in range(NDEPS[size]):
            deps.append({"uri": f"pkg:{rng.choice(ECO)}/{rng.choice(LIBS)}@{rng.randint(0, 9)}."
                                f"{rng.randint(0, 40)}.{rng.randint(0, 40)}",
                         "digest": {"sha256": hexd(rng, 64)}})
        bdef["resolvedDependencies"] = deps
        run["metadata"] = {"invocationId": f"run-{i:09d}",
                           "startedOn": f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T"
                                        f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"}
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": f"{comp}-{ver}.tar.gz", "digest": {"sha256": hexd(rng, 64)}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": bdef, "runDetails": run}}


def build_records(n, size, tag):
    rng = R(f"rec:{tag}:{size}")
    return [make_stmt(i, size, rng) for i in range(n)]


def jcs(obj):
    # RFC 8785 untuk subset data ini (string ASCII & bilangan bulat): kunci terurut, tanpa spasi.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64e(b): return base64.b64encode(b).decode()
def b64d(s): return base64.b64decode(s, validate=True)
def sha(b): return hashlib.sha256(b).digest()


def pae(t, body):
    return b"DSSEv1 %d %b %d %b" % (len(t), t, len(body), body)


def pae_ph(h, t, body):
    return b"DSSEv1-PH %d %b %d %b %d %b" % (len(h), h, len(t), t, len(body), body)

# ============================================================== algoritma
class ECDSA:
    name, pqc = "ECDSA-P256", False
    @staticmethod
    def keygen(): return ec.generate_private_key(ec.SECP256R1())
    @staticmethod
    def pub(sk): return sk.public_key()
    @staticmethod
    def sign(sk, m): return sk.sign(m, ec.ECDSA(hashes.SHA256()))
    @staticmethod
    def verify(pk, s, m): pk.verify(s, m, ec.ECDSA(hashes.SHA256()))


class MLDSA:
    name, pqc = "ML-DSA-44", True
    @staticmethod
    def keygen(): return mldsa.MLDSA44PrivateKey.generate()
    @staticmethod
    def pub(sk): return sk.public_key()
    @staticmethod
    def sign(sk, m): return sk.sign(m)
    @staticmethod
    def verify(pk, s, m): pk.verify(s, m)


class SLH:
    pqc = True
    def __init__(self, v): self.name = f"SLH-DSA-SHA2-{v}"
    def keygen(self): return O.generate(self.name)
    def pub(self, sk): return sk.public_key()
    def sign(self, sk, m): return sk.sign(m)
    def verify(self, pk, s, m): pk.verify(s, m)


class CtypesAlg:
    """ECDSA/ML-DSA lewat libcrypto ctypes — hanya untuk pemeriksaan kesetaraan backend."""
    def __init__(self, name, oname, pqc): self.name, self.oname, self.pqc = name, oname, pqc
    def keygen(self): return O.generate(self.oname)
    def pub(self, sk): return sk.public_key()
    def sign(self, sk, m): return sk.sign(m)
    def verify(self, pk, s, m): pk.verify(s, m)


ALGS = {"ECDSA-P256": ECDSA, "ML-DSA-44": MLDSA,
        "SLH-DSA-SHA2-128s": SLH("128s"), "SLH-DSA-SHA2-128f": SLH("128f")}
PQ = ["ML-DSA-44", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"]
KID = {"ECDSA-P256": "kid-ec-2026", "ML-DSA-44": "kid-ml-2027",
       "SLH-DSA-SHA2-128s": "kid-slhs-2027", "SLH-DSA-SHA2-128f": "kid-slhf-2027"}

KEYS = {}


def keystore():
    """Kunci penerbit dipersist ke cache/keys.pkl agar paket di cache tetap dapat diverifikasi lintas proses."""
    if KEYS:
        return KEYS
    from cryptography.hazmat.primitives import serialization as ser
    fn = os.path.join(CACHE, "keys.pkl")
    if os.path.exists(fn):
        raw = pickle.load(open(fn, "rb"))
        KEYS[KID["ECDSA-P256"]] = ser.load_der_private_key(raw["ECDSA-P256"], None)
        KEYS[KID["ML-DSA-44"]] = mldsa.MLDSA44PrivateKey.from_seed_bytes(raw["ML-DSA-44"])
        for a in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"):
            KEYS[KID[a]] = O.load_private(a, raw[a])
        return KEYS
    for a, A in ALGS.items():
        KEYS[KID[a]] = A.keygen()
    raw = {"ECDSA-P256": KEYS[KID["ECDSA-P256"]].private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                                              ser.NoEncryption()),
           "ML-DSA-44": KEYS[KID["ML-DSA-44"]].private_bytes_raw()}
    for a in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"):
        raw[a] = O.private_bytes_raw(KEYS[KID[a]])
    pickle.dump(raw, open(fn, "wb"))
    return KEYS


def registry(ks=None):
    ks = ks or keystore()
    return {KID[a]: {"alg": a, "pk": ALGS[a].pub(ks[KID[a]]), "pqc": ALGS[a].pqc} for a in ALGS}

# ============================================================== statistik
TT = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}


def pct(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p; f = math.floor(k); c = math.ceil(k)
    return xs[f] if f == c else xs[f] + (xs[c] - xs[f]) * (k - f)


def ci95(vals):
    n = len(vals); m = statistics.mean(vals)
    if n < 2: return (m, m, m)
    h = TT.get(n, 2.0) * statistics.stdev(vals) / math.sqrt(n)
    return (m, m - h, m + h)


def summarize(rounds_lists):
    """rounds_lists: list per putaran berisi sampel (ns). Satuan keluaran: us."""
    med = [statistics.median(r) / 1e3 for r in rounds_lists]
    p95 = [pct(r, .95) / 1e3 for r in rounds_lists]
    allx = [x for r in rounds_lists for x in r]
    m, l, h = ci95(med); m2, l2, h2 = ci95(p95)
    p50a, p95a = pct(allx, .5) / 1e3, pct(allx, .95) / 1e3
    return {"median_us": m, "median_ci": [l, h], "p95_us": m2, "p95_ci": [l2, h2],
            "mean_us": statistics.mean(allx) / 1e3, "p50_pooled_us": p50a, "p95_pooled_us": p95a,
            "p99_pooled_us": pct(allx, .99) / 1e3, "tail_ratio_p95_p50": p95a / p50a,
            "median_iqr_rounds": [pct(med, .25), pct(med, .75)],
            "median_per_round": med, "rounds": len(rounds_lists), "ops_per_round": len(rounds_lists[0])}


def ci_block(vals):
    m, l, h = ci95(vals)
    return {"mean": m, "ci": [l, h], "per_round": vals, "iqr": [pct(vals, .25), pct(vals, .75)]}

# ============================================================== amplop & verifikasi
def sign_entry(alg, sk, P, mode="prot", extra=None):
    A = ALGS[alg]; kid = KID[alg]
    if mode == "iso":
        return {"alg": alg, "keyid": kid, "sig": b64e(A.sign(sk, pae(PT, P)))}
    H = {"alg": alg, "kid": kid, "typ": PT_S, "pqc_required": A.pqc}
    if extra: H.update(extra)
    return {"protected": H, "sig": b64e(A.sign(sk, pae_ph(jcs(H), PT, P)))}


def envelope(P, entries):
    return {"payloadType": PT_S, "payload": b64e(P), "signatures": entries}


def issue(records, alg, ks, mode="prot"):
    """Alur penerbitan: rekaman -> JCS -> cari kunci -> tanda tangan -> simpan amplop."""
    out = []
    for rec in records:
        P = jcs(rec)
        sk = ks[KID[alg]]
        out.append(jcs(envelope(P, [sign_entry(alg, sk, P, mode)])))
    return out


def verify_entry(e, P, reg):
    """Kembalikan (alg, protected?, pqc?) bila sah, None bila gagal."""
    try:
        if "protected" in e:
            H = e["protected"]; kid, alg = H.get("kid"), H.get("alg"); m = pae_ph(jcs(H), PT, P); prot = True
        else:
            kid, alg = e.get("keyid"), e.get("alg"); m = pae(PT, P); prot = False
        r = reg.get(kid)
        if r is None or r["alg"] != alg:
            return None
        ALGS[alg].verify(r["pk"], b64d(e["sig"]), m)
        return (alg, prot, r["pqc"])
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, binascii.Error):
        return None


def verify_pkg(pkg, reg, policy="any"):
    """policy 'any' : terima bila ada >=1 tanda tangan sah (ambang DSSE = 1, perilaku lama);
       policy 'pqc' : wajib >=1 tanda tangan PQC sah ber-protected header dan tidak ada entri rusak."""
    try:
        d = json.loads(pkg) if isinstance(pkg, (bytes, str)) else pkg
        if d.get("payloadType") != PT_S: return False
        P = b64d(d["payload"])
    except (ValueError, KeyError, TypeError, binascii.Error):
        return False
    ok_pqc = False
    for e in d["signatures"]:
        v = verify_entry(e, P, reg)
        if v is None:
            if policy == "pqc": return False
            continue
        if policy == "any": return True
        if v[1] and v[2]: ok_pqc = True
    return ok_pqc if policy == "pqc" else False


def to_cbor(d):
    """Serialisasi biner pembanding: payload & tanda tangan sebagai byte mentah."""
    c = {"payloadType": d["payloadType"], "payload": b64d(d["payload"]), "signatures": []}
    for e in d["signatures"]:
        ce = {k: v for k, v in e.items() if k != "sig"}; ce["sig"] = b64d(e["sig"])
        if "protected" in ce and "legacy" in ce["protected"]:
            H = dict(ce["protected"])
            H["legacy"] = [{**x, "sig_sha256": bytes.fromhex(x["sig_sha256"])} for x in H["legacy"]]
            ce["protected"] = H
        c["signatures"].append(ce)
    return cbor2.dumps(c)

# ============================================================== cache paket bertanda tangan
def cached_pkgs(alg, n, size, tag, mode="prot"):
    fn = os.path.join(CACHE, f"{alg}_{n}_{size}_{tag}_{mode}.pkl")
    if os.path.exists(fn):
        with open(fn, "rb") as f:
            return pickle.load(f)
    recs = build_records(n, size, tag)
    pk = issue(recs, alg, keystore(), mode)
    with open(fn, "wb") as f:
        pickle.dump(pk, f)
    return pk

# ============================================================== env
def env():
    return {"python": platform.python_version(), "cryptography": cryptography.__version__,
            "openssl_cryptography": backend.openssl_version_text(), "openssl_ctypes_slhdsa": O.VERSION,
            "cbor2": cbor2.__version__ if hasattr(cbor2, "__version__") else "6.3.0",
            "platform": platform.platform(),
            "cpu": [l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")][0],
            "nproc": os.cpu_count(), "mem_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1e9, 1),
            "threads": 1, "seed": SEED,
            "ecdsa_mode": "ECDSA acak (nonce OpenSSL), SHA-256, DER",
            "mldsa_mode": "ML-DSA-44 hedged (bawaan OpenSSL), pure, konteks kosong",
            "slhdsa_mode": "SLH-DSA-SHA2-128s/128f bawaan OpenSSL (acak), pure, konteks kosong"}

# ============================================================== E1 primitif
PLAN_E1 = {"ECDSA-P256": dict(sign=2000, verify=2000, kg=500, warm=500),
           "ML-DSA-44": dict(sign=2000, verify=2000, kg=500, warm=500),
           "SLH-DSA-SHA2-128f": dict(sign=120, verify=600, kg=60, warm=20),
           "SLH-DSA-SHA2-128s": dict(sign=16, verify=200, kg=6, warm=2)}


DIST_N, BACKEND_OPS = 30000, 2000


def e1_micro(rounds=10):
    rng = R("e1")
    Hdemo = jcs({"alg": "ML-DSA-44", "kid": "kid-ml-2027", "typ": PT_S, "pqc_required": True})
    msgs = {s: pae_ph(Hdemo, PT, jcs(make_stmt(0, s, rng))) for s in SIZES}
    res = {a: {s: {"sign": [], "verify": []} for s in SIZES} for a in ALGS}
    kg = {a: [] for a in ALGS}
    keys = {a: ALGS[a].keygen() for a in ALGS}
    for a, A in ALGS.items():  # pemanasan
        sk = keys[a]; pk = A.pub(sk); w = PLAN_E1[a]["warm"]
        for _ in range(w):
            s = A.sign(sk, msgs["sedang"]); A.verify(pk, s, msgs["sedang"])
        for _ in range(max(1, w // 10)): A.keygen()
    for r in range(rounds):
        order = [(a, s) for a in ALGS for s in SIZES]; rng.shuffle(order)
        for a in rng.sample(list(ALGS), len(ALGS)):
            A = ALGS[a]; t = []
            for _ in range(PLAN_E1[a]["kg"]):
                t0 = pc(); A.keygen(); t.append(pc() - t0)
            kg[a].append(t)
        for a, s in order:
            A = ALGS[a]; sk = keys[a]; pk = A.pub(sk); m = msgs[s]; P = PLAN_E1[a]
            ts, tv, sigs = [], [], []
            for _ in range(P["sign"]):
                t0 = pc(); sg = A.sign(sk, m); ts.append(pc() - t0); sigs.append(sg)
            for j in range(P["verify"]):
                sg = sigs[j % len(sigs)]
                t0 = pc(); A.verify(pk, sg, m); tv.append(pc() - t0)
            res[a][s]["sign"].append(ts); res[a][s]["verify"].append(tv)
        log("e1 round", r)
    summ = {"msg_bytes": {s: len(msgs[s]) for s in SIZES}}
    for a in ALGS:
        summ[a] = {"keygen": summarize(kg[a])}
        for s in SIZES:
            summ[a][s] = {op: summarize(res[a][s][op]) for op in ("sign", "verify")}
    # distribusi penandatanganan ML-DSA-44 (rejection sampling), 30.000 operasi, pesan sedang
    sk = keys["ML-DSA-44"]; m = msgs["sedang"]
    for _ in range(min(1000, DIST_N)): sk.sign(m)
    t = []
    for _ in range(DIST_N):
        t0 = pc(); sk.sign(m); t.append((pc() - t0) / 1e3)
    t.sort()
    q = lambda p: pct(t, p)
    p_acc = 1 / 4.25
    Lq = lambda qq: max(1, math.ceil(math.log(1 - qq) / math.log(1 - p_acc)))
    qs = {"p10": .10, "p50": .5, "p75": .75, "p90": .9, "p95": .95, "p99": .99}
    meas = {k: q(v) for k, v in qs.items()}
    c = (meas["p95"] - meas["p50"]) / (Lq(.95) - Lq(.5)); f = meas["p50"] - Lq(.5) * c
    summ["mldsa_sign_dist"] = {"n": len(t), "measured": meas, "mean": statistics.mean(t),
                               "f_us": f, "c_us": c, "pred": {k: f + Lq(v) * c for k, v in qs.items()},
                               "pred_mean": f + 4.25 * c,
                               "L": {k: Lq(v) for k, v in qs.items()}}
    # kesetaraan backend: ML-DSA-44 & ECDSA lewat ctypes (OpenSSL 3.6.1) vs cryptography (OpenSSL 4.0.2)
    cmp = {}
    for name, oname, A0 in (("ML-DSA-44", "ML-DSA-44", MLDSA), ("ECDSA-P256", "EC-P256", ECDSA)):
        C = CtypesAlg(name, oname, A0.pqc); skc = C.keygen(); pkc = C.pub(skc)
        sk0 = A0.keygen(); pk0 = A0.pub(sk0)
        rr = {"ctypes_3.6.1": {"sign": [], "verify": []}, "cryptography_4.0.2": {"sign": [], "verify": []}}
        for _ in range(min(300, BACKEND_OPS)):
            C.verify(pkc, C.sign(skc, m), m); A0.verify(pk0, A0.sign(sk0, m), m)
        for r in range(5):
            for lab, (AA, s_, p_) in rng.sample([("ctypes_3.6.1", (C, skc, pkc)),
                                                 ("cryptography_4.0.2", (A0, sk0, pk0))], 2):
                ts, tv, sg = [], [], []
                for _ in range(BACKEND_OPS):
                    t0 = pc(); x = AA.sign(s_, m); ts.append(pc() - t0); sg.append(x)
                for x in sg:
                    t0 = pc(); AA.verify(p_, x, m); tv.append(pc() - t0)
                rr[lab]["sign"].append(ts); rr[lab]["verify"].append(tv)
        cmp[name] = {lab: {op: summarize(v[op]) for op in v} for lab, v in rr.items()}
    summ["backend_check"] = cmp
    return summ

# ============================================================== E2 penerbitan & verifikasi per-item (sedang)
PLAN_E2 = {"ECDSA-P256": {1000: 7, 10000: 5, 100000: 5}, "ML-DSA-44": {1000: 7, 10000: 5, 100000: 5},
           "SLH-DSA-SHA2-128f": {1000: 5}, "SLH-DSA-SHA2-128s": {100: 5}}


def e2_issuance():
    ks = keystore(); reg = registry(ks); res = {}
    ns = sorted({n for p in PLAN_E2.values() for n in p})
    for n in ns:
        recs = build_records(n, "sedang", "e2")
        algs = [a for a in ALGS if n in PLAN_E2[a]]
        for a in algs:
            issue(recs[:min(200, n // 5)], a, ks)  # pemanasan
        rounds = max(PLAN_E2[a][n] for a in algs)
        acc = {a: {"issue_s": [], "verify_s": []} for a in algs}
        rng = R(f"e2:{n}")
        for r in range(rounds):
            for a in rng.sample(algs, len(algs)):
                if r >= PLAN_E2[a][n]: continue
                t0 = pc(); pk = issue(recs, a, ks); t1 = pc()
                ok = sum(verify_pkg(p, reg) for p in pk); t2 = pc()
                assert ok == n
                acc[a]["issue_s"].append((t1 - t0) / 1e9); acc[a]["verify_s"].append((t2 - t1) / 1e9)
                acc[a]["bytes"] = sum(len(x) for x in pk)
            log("e2", n, "round", r)
        for a in algs:
            res.setdefault(a, {})[str(n)] = {"issue": ci_block(acc[a]["issue_s"]),
                                             "verify": ci_block(acc[a]["verify_s"]), "bytes": acc[a]["bytes"]}
    return res

# ============================================================== E3 verifikasi campuran (sedang)
E3_N = 10000
E3_POOL = {"ECDSA-P256": E3_N, "ML-DSA-44": E3_N, "SLH-DSA-SHA2-128f": E3_N, "SLH-DSA-SHA2-128s": 1000}


def e3_pkgs(a):
    """Paket bertanda tangan (sedang, mode prot) yang dipakai bersama E3 dan E6."""
    return cached_pkgs(a, E3_POOL[a], "sedang", "e3")


def e3_mixed(rounds=5):
    n = E3_N; reg = registry(); res = {}
    pk_ec = e3_pkgs("ECDSA-P256")
    for tgt in PQ:
        pool = E3_POOL[tgt]; pk_t = e3_pkgs(tgt)
        rng = R(f"e3:{tgt}"); out = {"pool_unique": pool}
        for prop in (0, 25, 50, 75, 100):
            k = n * prop // 100
            idx = list(range(n)); rng.shuffle(idx); tset = set(idx[:k])
            batch = [pk_t[i % pool] if i in tset else pk_ec[i] for i in range(n)]
            for p in batch[:500]: verify_pkg(p, reg)
            th = []
            for r in range(rounds):
                rng.shuffle(batch)
                t0 = pc(); ok = sum(verify_pkg(p, reg) for p in batch); dt = (pc() - t0) / 1e9
                assert ok == n
                th.append(n / dt)
            out[str(prop)] = ci_block(th)
            log("e3", tgt, prop, round(out[str(prop)]["mean"], 1))
        res[tgt] = out
    return res

# ============================================================== E4 pembaruan arsip per-item (sedang)
PLAN_E4 = {"ML-DSA-44": {1000: 5, 10000: 5, 100000: 5}, "SLH-DSA-SHA2-128f": {1000: 5},
           "SLH-DSA-SHA2-128s": {100: 5}}


def legacy_archive(n, tag="e4"):
    return cached_pkgs("ECDSA-P256", n, "sedang", tag, mode="iso")


def migrate_item(p, tgt, sk_t, pk_ec):
    """baca + verifikasi bukti ECDSA lama -> tanda tangani PQC (header mengikat hash bukti lama) -> tulis."""
    d = json.loads(p); P = b64d(d["payload"]); e = d["signatures"][-1]; sig = b64d(e["sig"])
    ECDSA.verify(pk_ec, sig, pae(PT, P))
    return d, P, sig


def e4_archive():
    ks = keystore(); reg = registry(ks); res = {}
    pk_ec = reg[KID["ECDSA-P256"]]["pk"]
    for tgt, plan in PLAN_E4.items():
        sk_t = ks[KID[tgt]]; res[tgt] = {}
        for n, rounds in plan.items():
            arsip = legacy_archive(n)
            before = sum(len(x) for x in arsip)
            times = []; parts = {"read_verify_s": [], "sign_s": [], "write_s": []}
            for r in range(rounds):
                new = []; tv = ts = tw = 0
                t0 = pc()
                for p in arsip:
                    a = pc()
                    d, P, sig = migrate_item(p, tgt, sk_t, pk_ec)
                    b = pc()
                    ent = sign_entry(tgt, sk_t, P, "prot", extra={
                        "legacy": [{"alg": "ECDSA-P256", "kid": KID["ECDSA-P256"], "sig_sha256": sha(sig).hex()}]})
                    c = pc()
                    d["signatures"].append(ent); new.append(jcs(d))
                    dd = pc(); tv += b - a; ts += c - b; tw += dd - c
                times.append((pc() - t0) / 1e9)
                parts["read_verify_s"].append(tv / 1e9); parts["sign_s"].append(ts / 1e9)
                parts["write_s"].append(tw / 1e9)
                log("e4", tgt, n, "round", r, round(times[-1], 2))
            assert all(verify_pkg(x, reg, "pqc") for x in new[:50])
            after = sum(len(x) for x in new)
            after_cbor = sum(len(to_cbor(json.loads(x))) for x in new)
            res[tgt][str(n)] = {"total": ci_block(times), "parts_mean_s": {k: statistics.mean(v) for k, v in parts.items()},
                                "parts": parts, "bytes_before": before, "bytes_after": after,
                                "bytes_after_cbor": after_cbor}
    return res

# ============================================================== E5 ukuran & varian penyimpanan
PLAN_E5_N = {"ECDSA-P256": 1000, "ML-DSA-44": 1000, "SLH-DSA-SHA2-128f": 150, "SLH-DSA-SHA2-128s": 30}


def e5_sizes():
    ks = keystore(); res = {}
    from cryptography.hazmat.primitives import serialization as ser
    ecpk = ks[KID["ECDSA-P256"]].public_key()
    res["pubkey_bytes"] = {
        "ECDSA-P256": len(ecpk.public_bytes(ser.Encoding.X962, ser.PublicFormat.CompressedPoint)),
        "ECDSA-P256_uncompressed": len(ecpk.public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)),
        "ML-DSA-44": len(ks[KID["ML-DSA-44"]].public_key().public_bytes_raw()),
        "SLH-DSA-SHA2-128s": len(ks[KID["SLH-DSA-SHA2-128s"]].public_bytes_raw()),
        "SLH-DSA-SHA2-128f": len(ks[KID["SLH-DSA-SHA2-128f"]].public_bytes_raw())}
    # ukuran paket satu bukti untuk 3 ukuran isi, mode iso & prot, JSON & CBOR
    pkg = {}
    for s in SIZES:
        pkg[s] = {}
        for a in ALGS:
            recs = build_records(PLAN_E5_N[a], s, "e5")
            rows = {"data": [], "iso_json": [], "prot_json": [], "iso_cbor": [], "prot_cbor": [], "sig": []}
            for rec in recs:
                P = jcs(rec); e = sign_entry(a, ks[KID[a]], P, "prot"); sig = b64d(e["sig"])
                iso = {"alg": a, "keyid": KID[a], "sig": e["sig"]}
                d_p = envelope(P, [e]); d_i = envelope(P, [iso])
                rows["data"].append(len(P)); rows["sig"].append(len(sig))
                rows["prot_json"].append(len(jcs(d_p))); rows["iso_json"].append(len(jcs(d_i)))
                rows["prot_cbor"].append(len(to_cbor(d_p))); rows["iso_cbor"].append(len(to_cbor(d_i)))
            pkg[s][a] = {k: {"mean": statistics.mean(v), "min": min(v), "max": max(v)} for k, v in rows.items()}
            pkg[s][a]["n"] = len(recs)
        log("e5 size", s)
    res["package"] = pkg
    # varian penyimpanan arsip (sedang) untuk model anggaran storage, 3 replikasi dataset
    reps = []
    for rep in range(3):
        out = {}
        for tgt in PQ:
            n = PLAN_E5_N[tgt]
            recs = build_records(n, "sedang", f"store{rep}")
            rows = {k: [] for k in ("s0_json", "s0_cbor", "dual_json", "dual_cbor", "pqc_json", "pqc_cbor", "data")}
            for rec in recs:
                P = jcs(rec)
                leg = sign_entry("ECDSA-P256", ks[KID["ECDSA-P256"]], P, "iso")
                ent = sign_entry(tgt, ks[KID[tgt]], P, "prot", extra={
                    "legacy": [{"alg": "ECDSA-P256", "kid": KID["ECDSA-P256"],
                                "sig_sha256": sha(b64d(leg["sig"])).hex()}]})
                d0 = envelope(P, [leg]); dd = envelope(P, [leg, ent]); dq = envelope(P, [ent])
                rows["data"].append(len(P))
                rows["s0_json"].append(len(jcs(d0))); rows["s0_cbor"].append(len(to_cbor(d0)))
                rows["dual_json"].append(len(jcs(dd))); rows["dual_cbor"].append(len(to_cbor(dd)))
                rows["pqc_json"].append(len(jcs(dq))); rows["pqc_cbor"].append(len(to_cbor(dq)))
            out[tgt] = {k: statistics.mean(v) for k, v in rows.items()}
        reps.append(out)
        log("e5 storage rep", rep)
    res["storage_variants"] = reps
    return res

# ============================================================== Skenario E: sertifikasi batch
def mth_proofs(leaves):
    """Pohon Merkle RFC 6962/9162 (prefiks 0x00 daun, 0x01 simpul). Kembalikan (root, bukti per daun)."""
    n = len(leaves)
    if n == 1:
        return leaves[0], [[]]
    k = 1 << ((n - 1).bit_length() - 1)
    lr, lp = mth_proofs(leaves[:k]); rr, rp = mth_proofs(leaves[k:])
    for p in lp: p.append(rr)
    for p in rp: p.append(lr)
    return sha(b"\x01" + lr + rr), lp + rp


def mth_root(leaves):
    n = len(leaves)
    if n == 1: return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return sha(b"\x01" + mth_root(leaves[:k]) + mth_root(leaves[k:]))


def verify_inclusion(idx, size, leaf, proof, root):
    """RFC 9162 §2.1.3.2."""
    if idx >= size: return False
    fn, sn, r = idx, size - 1, leaf
    for p in proof:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = sha(b"\x01" + p + r)
            if not fn & 1:
                while not (fn & 1) and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            r = sha(b"\x01" + r + p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root


def leaf_of(P):
    return sha(b"\x00" + pae(PT, P))


ROOT_ALGS = {"ML-DSA-44": ["ML-DSA-44"], "SLH-DSA-SHA2-128s": ["SLH-DSA-SHA2-128s"],
             "SLH-DSA-SHA2-128f": ["SLH-DSA-SHA2-128f"], "dual(ML-DSA-44+SLH-128s)": ["ML-DSA-44", "SLH-DSA-SHA2-128s"]}
BT = b"application/vnd.batch-header+json"


def sign_batch_header(H, algs, ks):
    hb = jcs(H)
    return [{"alg": a, "kid": KID[a], "sig": b64e(ALGS[a].sign(ks[KID[a]], pae_ph(hb, BT, b"")))} for a in algs]


def make_batch(Ps, design, algs, ks, batch_id, prev):
    """Ps: daftar payload kanonis (bytes). Kembalikan (batch_record dict, item_records list of dict)."""
    M = len(Ps)
    if design == "merkle":
        leaves = [leaf_of(P) for P in Ps]
        root, proofs = mth_proofs(leaves)
        items = [{"payloadType": PT_S, "payload": b64e(P),
                  "batch": {"id": batch_id, "i": i, "proof": [b64e(h) for h in proofs[i]]}} for i, P in enumerate(Ps)]
    else:  # hash-chain (linked list): h_i = SHA256(PAE_i || h_{i-1})
        h = prev; items = []
        for i, P in enumerate(Ps):
            items.append({"payloadType": PT_S, "payload": b64e(P), "batch": {"id": batch_id, "i": i, "prev": b64e(h)}})
            h = sha(pae(PT, P) + h)
        root = h
    H = {"typ": "batch", "scheme": design, "batch_id": batch_id, "count": M, "prev_batch_root": prev.hex(),
         "root": root.hex(), "algs": [{"alg": a, "kid": KID[a]} for a in algs], "pqc_required": True}
    return {"protected": H, "signatures": sign_batch_header(H, algs, ks)}, items, root


def verify_batch_header(B, reg, need_pqc=True):
    H = B["protected"]; hb = jcs(H); ok = 0
    declared = {(x["alg"], x["kid"]) for x in H.get("algs", [])}
    present = set()
    for s in B["signatures"]:
        r = reg.get(s["kid"])
        if r is None or r["alg"] != s["alg"] or (s["alg"], s["kid"]) not in declared: return False
        try:
            ALGS[s["alg"]].verify(r["pk"], b64d(s["sig"]), pae_ph(hb, BT, b""))
        except (InvalidSignature, ValueError, binascii.Error):
            return False
        present.add((s["alg"], s["kid"])); ok += r["pqc"]
    return present == declared and (ok > 0 or not need_pqc)


def audit_full_batch(B, items, reg, prev):
    """Pola A: verifikasi seluruh M item terhadap header bertanda tangan (deteksi truncation/reordering)."""
    if not verify_batch_header(B, reg): return False
    H = B["protected"]
    if H["count"] != len(items) or H["prev_batch_root"] != prev.hex(): return False
    if [it["batch"]["i"] for it in items] != list(range(len(items))): return False
    if any(it["batch"]["id"] != H["batch_id"] for it in items): return False
    Ps = [b64d(it["payload"]) for it in items]
    if H["scheme"] == "merkle":
        root = mth_root([leaf_of(P) for P in Ps])
    else:
        h = prev
        for P in Ps: h = sha(pae(PT, P) + h)
        root = h
    return root.hex() == H["root"]


def lookup_item(B, items, i, reg, header_ok=None):
    """Pola B: verifikasi satu item acak. header_ok=True -> header sudah diverifikasi & di-cache."""
    if header_ok is None and not verify_batch_header(B, reg): return False
    H = B["protected"]; it = items[i]; bi = it["batch"]
    if bi["id"] != H["batch_id"] or bi["i"] >= H["count"]: return False
    P = b64d(it["payload"])
    if H["scheme"] == "merkle":
        return verify_inclusion(bi["i"], H["count"], leaf_of(P), [b64d(x) for x in bi["proof"]], bytes.fromhex(H["root"]))
    h = b64d(bi["prev"])  # rantai: butuh item i..M-1 untuk menghitung ulang kepala
    h = sha(pae(PT, P) + h)
    for it2 in items[i + 1:]:
        h = sha(pae(PT, b64d(it2["payload"])) + h)
    return h.hex() == H["root"]


def item_cbor(it):
    b = dict(it["batch"])
    if "proof" in b: b["proof"] = [b64d(x) for x in b["proof"]]
    if "prev" in b: b["prev"] = b64d(b["prev"])
    return cbor2.dumps({"payloadType": it["payloadType"], "payload": b64d(it["payload"]), "batch": b})


def batch_cbor(B):
    H = dict(B["protected"]); H["root"] = bytes.fromhex(H["root"]); H["prev_batch_root"] = bytes.fromhex(H["prev_batch_root"])
    return cbor2.dumps({"protected": H, "signatures": [{**s, "sig": b64d(s["sig"])} for s in B["signatures"]]})


PLAN_BATCH = {10: 12, 100: 6, 1000: 2}  # jumlah batch per putaran untuk tiap M


def e_batch(rounds=5):
    ks = keystore(); reg = registry(ks); res = {"plan_batches_per_round": PLAN_BATCH}
    pk_ec = reg[KID["ECDSA-P256"]]["pk"]
    recs = build_records(max(M * b for M, b in PLAN_BATCH.items()), "sedang", "batch")
    Pall = [jcs(r) for r in recs]
    legacy = legacy_archive(len(Pall), "batchleg")  # arsip ECDSA lama untuk mode migrasi
    rng = R("batch")
    for ra, algs in ROOT_ALGS.items():
        res[ra] = {}
        for design in ("merkle", "chain"):
            res[ra][design] = {}
            for M, nb in PLAN_BATCH.items():
                acc = {k: [] for k in ("issue_s_per_item", "migrate_s_per_item", "auditA_s_per_item",
                                       "lookupB_s", "lookupB_cached_s")}
                store = None
                for r in range(rounds):
                    prev = sha(b"genesis"); batches = []
                    t0 = pc()
                    for b in range(nb):
                        Ps = Pall[b * M:(b + 1) * M]
                        B, items, root = make_batch(Ps, design, algs, ks, f"b-{M}-{b}", prev)
                        js_items = [jcs(it) for it in items]; js_B = jcs(B)
                        batches.append((B, items, prev, js_items, js_B)); prev = root
                    acc["issue_s_per_item"].append((pc() - t0) / 1e9 / (nb * M))
                    if design == "merkle":  # mode migrasi: verifikasi ECDSA lama per item lalu batch
                        prev2 = sha(b"genesis"); t0 = pc()
                        for b in range(nb):
                            Ps = []
                            for p in legacy[b * M:(b + 1) * M]:
                                d = json.loads(p); P = b64d(d["payload"]); e = d["signatures"][-1]
                                ECDSA.verify(pk_ec, b64d(e["sig"]), pae(PT, P)); Ps.append(P)
                            B, items, root = make_batch(Ps, design, algs, ks, f"m-{M}-{b}", prev2)
                            [jcs(it) for it in items]; jcs(B); prev2 = root
                        acc["migrate_s_per_item"].append((pc() - t0) / 1e9 / (nb * M))
                    # Pola A: audit seluruh batch (parsing dari JSON tersimpan)
                    t0 = pc(); okA = 0
                    for (B, items, pv, js_items, js_B) in batches:
                        okA += audit_full_batch(json.loads(js_B), [json.loads(x) for x in js_items], reg, pv)
                    acc["auditA_s_per_item"].append((pc() - t0) / 1e9 / (nb * M)); assert okA == nb
                    # Pola B: 100 pencarian item acak (header diverifikasi tiap kali / di-cache)
                    tl, tc = [], []
                    for _ in range(100):
                        B, items, pv, js_items, js_B = batches[rng.randrange(nb)]; i = rng.randrange(M)
                        t0 = pc()
                        Bj = json.loads(js_B)
                        need = range(i, M) if design == "chain" else [i]
                        its = {j: json.loads(js_items[j]) for j in need}
                        seq = [its[j] for j in sorted(its)]
                        ok = lookup_item(Bj, [None] * i + seq if design == "chain" else {i: its[i]}, i, reg)
                        tl.append(pc() - t0); assert ok
                        t0 = pc()
                        its = {j: json.loads(js_items[j]) for j in need}
                        seq = [its[j] for j in sorted(its)]
                        ok = lookup_item(Bj, [None] * i + seq if design == "chain" else {i: its[i]}, i, reg, header_ok=True)
                        tc.append(pc() - t0); assert ok
                    acc["lookupB_s"].append(statistics.mean(tl) / 1e9); acc["lookupB_cached_s"].append(statistics.mean(tc) / 1e9)
                    if store is None:
                        it_json = [len(x) for (_, _, _, xs, _) in batches for x in xs]
                        it_cbor = [len(item_cbor(it)) for (_, items, _, _, _) in batches for it in items]
                        b_json = statistics.mean(len(js_B) for (_, _, _, _, js_B) in batches)
                        b_cbor = statistics.mean(len(batch_cbor(B)) for (B, _, _, _, _) in batches)
                        store = {"item_json": statistics.mean(it_json), "item_cbor": statistics.mean(it_cbor),
                                 "batch_json": b_json, "batch_cbor": b_cbor,
                                 "per_item_json": statistics.mean(it_json) + b_json / M,
                                 "per_item_cbor": statistics.mean(it_cbor) + b_cbor / M,
                                 "payload_b64_json_mean": statistics.mean(len(b64e(P)) for P in Pall[:nb * M])}
                out = {k: ci_block(v) for k, v in acc.items() if v}
                out["storage"] = store; out["batches_per_round"] = nb
                res[ra][design][str(M)] = out
                log("batch", ra, design, M, "issue/item us", round(out["issue_s_per_item"]["mean"] * 1e6, 1))
    # biaya per-item tanpa batch untuk pembanding (payload sama, mode prot)
    base = {}
    for a in ALGS:
        n = {"ECDSA-P256": 2000, "ML-DSA-44": 2000, "SLH-DSA-SHA2-128f": 150, "SLH-DSA-SHA2-128s": 12}[a]
        tt = []
        for r in range(rounds):
            t0 = pc(); pk = issue(recs[:n], a, ks); tt.append((pc() - t0) / 1e9 / n)
        base[a] = {"issue_s_per_item": ci_block(tt), "pkg_json_mean": statistics.mean(len(x) for x in pk),
                   "pkg_cbor_mean": statistics.mean(len(to_cbor(json.loads(x))) for x in pk)}
        log("batch baseline", a)
    res["per_item_baseline"] = base
    # biaya hashing murni per item (untuk model amortisasi): JCS sudah ada, ukur leaf hash + serialisasi item
    return res

# ============================================================== E6 validasi keamanan
E6_N, E6_BATCH = 500, (5, 100, 100)  # (jumlah batch, M, percobaan per batch)


def e6_tamper(n=None):
    n = n or E6_N
    ks = keystore(); reg = registry(ks); res = {}
    other = {a: ALGS[a].pub(ALGS[a].keygen()) for a in ALGS}
    rng = R("e6")
    for a in ALGS:
        pk_list = e3_pkgs(a)[:n]
        acc = {k: 0 for k in ("asli", "isi_diubah", "kunci_salah", "tanda_tangan_rusak",
                              "metadata_alg_salah", "metadata_kid_salah")}
        for p in pk_list:
            d = json.loads(p)
            acc["asli"] += verify_pkg(d, reg, "any")
            d2 = json.loads(p); st = json.loads(b64d(d2["payload"]))
            st["subject"][0]["digest"]["sha256"] = hexd(rng, 64); d2["payload"] = b64e(jcs(st))
            acc["isi_diubah"] += verify_pkg(d2, reg, "any")
            reg2 = dict(reg); kid = KID[a]; reg2[kid] = {**reg[kid], "pk": other[a]}
            acc["kunci_salah"] += verify_pkg(d, reg2, "any")
            d3 = json.loads(p); sig = bytearray(b64d(d3["signatures"][0]["sig"]))
            i = rng.randrange(len(sig)); sig[i] ^= 1 << rng.randrange(8); d3["signatures"][0]["sig"] = b64e(bytes(sig))
            acc["tanda_tangan_rusak"] += verify_pkg(d3, reg, "any")
            d4 = json.loads(p); b = rng.choice([x for x in ALGS if x != a])
            d4["signatures"][0]["protected"] = {**d4["signatures"][0]["protected"], "alg": b, "kid": KID[b]}
            acc["metadata_alg_salah"] += verify_pkg(d4, reg, "any")
            d5 = json.loads(p); d5["signatures"][0]["protected"] = {**d5["signatures"][0]["protected"], "kid": "kid-tidak-ada"}
            acc["metadata_kid_salah"] += verify_pkg(d5, reg, "any")
        res[a] = {"n": n, "diterima": acc}
        log("e6 per-item", a, acc)
    # serangan khusus transisi pada arsip dua bukti (legacy ECDSA + ML-DSA-44 protected)
    leg = legacy_archive(n, "e6leg"); pk_ec = reg[KID["ECDSA-P256"]]["pk"]; sk_ml = ks[KID["ML-DSA-44"]]
    sk_ec = ks[KID["ECDSA-P256"]]  # simulasi penyerang CRQC: kunci privat ECDSA dianggap telah dipulihkan (Shor)
    dual = []
    for p in leg:
        d, P, sig = migrate_item(p, "ML-DSA-44", sk_ml, pk_ec)
        d["signatures"].append(sign_entry("ML-DSA-44", sk_ml, P, "prot", extra={
            "legacy": [{"alg": "ECDSA-P256", "kid": KID["ECDSA-P256"], "sig_sha256": sha(sig).hex()}]}))
        dual.append(jcs(d))
    tr = {k: {"any": 0, "pqc": 0} for k in ("asli_dua_bukti", "stripping_klasik", "stripping_crqc_payload_palsu",
                                            "header_pqc_downgrade", "payload_diubah_bukti_pqc_dipertahankan")}
    for p in dual:
        for pol in ("any", "pqc"):
            tr["asli_dua_bukti"][pol] += verify_pkg(p, reg, pol)
            d = json.loads(p); d["signatures"] = [d["signatures"][0]]
            tr["stripping_klasik"][pol] += verify_pkg(d, reg, pol)
            d = json.loads(p); st = json.loads(b64d(d["payload"]))
            st["subject"][0]["digest"]["sha256"] = "f" * 64; P2 = jcs(st)
            d["payload"] = b64e(P2); d["signatures"] = [sign_entry("ECDSA-P256", sk_ec, P2, "iso")]
            tr["stripping_crqc_payload_palsu"][pol] += verify_pkg(d, reg, pol)
            d = json.loads(p); d["signatures"][1]["protected"] = {**d["signatures"][1]["protected"], "pqc_required": False}
            tr["header_pqc_downgrade"][pol] += verify_pkg(d, reg, pol)
            d = json.loads(p); st = json.loads(b64d(d["payload"])); st["subject"][0]["digest"]["sha256"] = "e" * 64
            P2 = jcs(st); d["payload"] = b64e(P2); d["signatures"][0] = sign_entry("ECDSA-P256", sk_ec, P2, "iso")
            tr["payload_diubah_bukti_pqc_dipertahankan"][pol] += verify_pkg(d, reg, pol)
    res["transisi_dua_bukti"] = {"n": n, "diterima": tr}
    log("e6 transisi", tr)
    # serangan batch: truncation & reordering (M=100, 5 batch) untuk merkle & chain, akar ML-DSA-44
    recs = build_records(E6_BATCH[0] * E6_BATCH[1], "sedang", "e6b"); Ps = [jcs(r) for r in recs]
    NB, MB, TR = E6_BATCH
    bt = {}
    for design in ("merkle", "chain"):
        acc = {k: 0 for k in ("asli", "truncation_item_terakhir", "truncation_count_diubah", "reordering_tukar_2_item",
                              "substitusi_item_dari_batch_lain", "isi_item_diubah")}
        prev = sha(b"genesis"); tot = 0
        for b in range(NB):
            B, items, root = make_batch(Ps[b * MB:(b + 1) * MB], design, ["ML-DSA-44"], ks, f"e6-{b}", prev)
            for trial in range(TR):
                acc["asli"] += audit_full_batch(B, items, reg, prev)
                k = rng.randint(1, 5)
                acc["truncation_item_terakhir"] += audit_full_batch(B, items[:-k], reg, prev)
                B2 = json.loads(jcs(B)); B2["protected"]["count"] = MB - k
                acc["truncation_count_diubah"] += audit_full_batch(B2, items[:-k], reg, prev)
                it2 = [json.loads(jcs(x)) for x in items]; i, j = rng.sample(range(MB), 2)
                it2[i]["payload"], it2[j]["payload"] = it2[j]["payload"], it2[i]["payload"]
                acc["reordering_tukar_2_item"] += audit_full_batch(B, it2, reg, prev)
                # item dari batch lain disisipkan (pencarian tunggal Pola B)
                i = rng.randrange(MB); foreign = json.loads(jcs(items[i])); foreign["payload"] = b64e(Ps[(b + 1) % NB * MB + i])
                arr = [None] * MB; arr[i] = foreign
                if design == "chain": arr = [json.loads(jcs(x)) for x in items]; arr[i] = foreign
                acc["substitusi_item_dari_batch_lain"] += lookup_item(B, arr, i, reg)
                it3 = [json.loads(jcs(x)) for x in items]; i = rng.randrange(MB)
                st = json.loads(b64d(it3[i]["payload"])); st["subject"][0]["digest"]["sha256"] = "d" * 64
                it3[i]["payload"] = b64e(jcs(st))
                acc["isi_item_diubah"] += lookup_item(B, it3, i, reg)
                tot += 1
            prev = root
        bt[design] = {"n": tot, "diterima": acc}
        log("e6 batch", design, acc)
    res["batch"] = bt
    return res


# ============================================================== Uji skala paralel (1 vs 2 proses pekerja)
_PAR = {}


def _par_mig(rng_):
    lo, hi = rng_
    ks = keystore(); reg = registry(ks); pk_ec = reg[KID["ECDSA-P256"]]["pk"]; sk = ks[KID["ML-DSA-44"]]
    for p in _PAR["arsip"][lo:hi]:
        d, P, sig = migrate_item(p, "ML-DSA-44", sk, pk_ec)
        d["signatures"].append(sign_entry("ML-DSA-44", sk, P, "prot", extra={
            "legacy": [{"alg": "ECDSA-P256", "kid": KID["ECDSA-P256"], "sig_sha256": sha(sig).hex()}]}))
        jcs(d)
    return hi - lo


def _par_ver(rng_):
    lo, hi = rng_
    reg = registry(keystore())
    return sum(verify_pkg(p, reg) for p in _PAR["pk"][lo:hi])


def e_par(n=20000, rounds=5):
    """Memeriksa asumsi skala linier per inti: migrasi arsip (ECDSA->ML-DSA-44) dan verifikasi ML-DSA-44
    dengan 1 vs 2 proses pekerja (fork, data dibagi rata). Mesin uji memiliki 2 vCPU."""
    import multiprocessing as mp
    keystore()
    _PAR["arsip"] = legacy_archive(n, "par")
    _PAR["pk"] = e3_pkgs("ML-DSA-44")
    res = {"n": n, "nproc": os.cpu_count()}
    for job, fn, N in (("migrasi", _par_mig, n), ("verifikasi", _par_ver, len(_PAR["pk"]))):
        res[job] = {}
        for W in (1, 2):
            with mp.get_context("fork").Pool(W) as pool:
                pool.map(fn, [(0, 200)] * W)  # pemanasan
                tt = []
                for r in range(rounds):
                    parts = [(i * N // W, (i + 1) * N // W) for i in range(W)]
                    t0 = pc(); done = sum(pool.map(fn, parts)); tt.append((pc() - t0) / 1e9)
                    assert done == N or job == "verifikasi"
            res[job][str(W)] = ci_block([N / x for x in tt])
            log("e_par", job, W, round(res[job][str(W)]["mean"], 1))
        res[job]["speedup"] = res[job]["2"]["mean"] / res[job]["1"]["mean"]
    return res


FUN = {"e1": e1_micro, "e2": e2_issuance, "e3": e3_mixed, "e4": e4_archive, "e5": e5_sizes,
       "e_batch": e_batch, "e6": e6_tamper, "e_par": e_par}

if __name__ == "__main__":
    which = sys.argv[1:] or list(FUN)
    if os.path.exists(RESULTS):
        OUT.update(json.load(open(RESULTS)))
    OUT["env"] = env()
    log(OUT["env"])
    for w in which:
        t = time.time()
        OUT[w] = FUN[w]()
        OUT.setdefault("durations_s", {})[w] = round(time.time() - t, 1)
        log(w, "selesai dalam", round(time.time() - t, 1), "s")
        tmp = RESULTS + ".tmp"
        json.dump(OUT, open(tmp, "w"), indent=1); os.replace(tmp, RESULTS)

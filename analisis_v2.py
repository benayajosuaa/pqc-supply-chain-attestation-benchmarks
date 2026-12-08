"""Analisis turunan, Skenario F (simulasi migrasi terkendala resource), dan pembuatan Gambar 1-4.
Masukan : hasil_eksperimen_v2.json  ->  Keluaran: angka_paper.json + fig1..fig4 (PNG 300 dpi).
Semua parameter simulasi diambil dari pengukuran (tidak ada angka yang dimasukkan manual selain
asumsi operasional yang dinyatakan eksplisit di ASUMSI).
"""
import json, math, statistics, sys, os
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
RES = json.load(open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "hasil_eksperimen_v2.json")))
FIG = os.path.join(HERE, "fig"); os.makedirs(FIG, exist_ok=True)
EC, ML, SS, SF = "ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"
PQ = [ML, SS, SF]
DUAL = "dual(ML-DSA-44+SLH-128s)"
OUT = {}

ASUMSI = {"C_cores": 8, "U_max": 0.80, "U_peak": [0.30, 0.50, 0.70], "R_peak_trough": 3.0,
          "R_sensitivity": [2.0, 5.0], "N": [1e7, 1e8], "offpeak_u": [4, 6, 8], "peak_hour": 14,
          "K_waves": 10, "budgets": [1.0, 1.5, 2.0, 3.5]}
OUT["asumsi"] = ASUMSI


def mean(x): return statistics.mean(x)


# ------------------------------------------------------------------ E1
e1 = RES.get("e1", {})
if e1:
    t2 = {}
    for a in [EC, ML, SS, SF]:
        row = {"keygen": e1[a]["keygen"]}
        for op in ("sign", "verify"):
            row[op] = e1[a]["sedang"][op]
        t2[a] = {k: {"median": v["median_us"], "ci": v["median_ci"], "p95": v["p95_us"], "mean": v["mean_us"],
                     "p99": v["p99_pooled_us"], "tail": v["tail_ratio_p95_p50"], "iqr": v["median_iqr_rounds"]}
                 for k, v in row.items()}
    for a in t2:
        for op in ("keygen", "sign", "verify"):
            t2[a][op]["ratio_vs_ec"] = t2[a][op]["median"] / t2[EC][op]["median"]
    OUT["tabel2"] = t2
    OUT["e1_sizes"] = {a: {s: {op: e1[a][s][op]["median_us"] for op in ("sign", "verify")} for s in ("kecil", "sedang", "besar")}
                       for a in [EC, ML, SS, SF]}
    OUT["msg_bytes"] = e1["msg_bytes"]
    d = e1["mldsa_sign_dist"]
    OUT["mldsa_dist"] = {"p50": d["measured"]["p50"], "p95": d["measured"]["p95"], "p99": d["measured"]["p99"],
                         "mean": d["mean"], "f": d["f_us"], "c": d["c_us"], "pred_p99": d["pred"]["p99"],
                         "err_p99": (d["pred"]["p99"] - d["measured"]["p99"]) / d["measured"]["p99"],
                         "pred_mean": d["pred_mean"], "err_mean": (d["pred_mean"] - d["mean"]) / d["mean"],
                         "tail": d["measured"]["p95"] / d["measured"]["p50"]}
    bc = {}
    for a, v in e1["backend_check"].items():
        c, p = v["ctypes_3.6.1"], v["cryptography_4.0.2"]
        bc[a] = {op: {"ctypes": c[op]["median_us"], "crypto": p[op]["median_us"],
                      "diff": (c[op]["median_us"] - p[op]["median_us"]) / p[op]["median_us"]} for op in ("sign", "verify")}
    OUT["backend_check"] = bc

# ------------------------------------------------------------------ E2 + model aplikasi
e2 = RES.get("e2", {})
if e2 and e1:
    sbar = {a: e1[a]["sedang"]["sign"]["mean_us"] / 1e6 for a in [EC, ML, SS, SF]}
    vbar = {a: e1[a]["sedang"]["verify"]["mean_us"] / 1e6 for a in [EC, ML, SS, SF]}
    c_app = mean([e2[EC][n]["issue"]["mean"] / int(n) - sbar[EC] for n in e2[EC]])
    v_app = mean([e2[EC][n]["verify"]["mean"] / int(n) - vbar[EC] for n in e2[EC]])
    t3 = {}
    for a in [EC, ML, SS, SF]:
        t3[a] = {}
        for n in ("1000", "10000", "100000"):
            pi, pv = int(n) * (c_app + sbar[a]), int(n) * (v_app + vbar[a])
            meas = e2[a].get(n)
            t3[a][n] = {"pred_issue": pi, "pred_verify": pv}
            if meas:
                t3[a][n].update({"issue": meas["issue"]["mean"], "issue_ci": meas["issue"]["ci"],
                                 "verify": meas["verify"]["mean"], "verify_ci": meas["verify"]["ci"],
                                 "err_issue": (pi - meas["issue"]["mean"]) / meas["issue"]["mean"],
                                 "err_verify": (pv - meas["verify"]["mean"]) / meas["verify"]["mean"],
                                 "bytes": meas["bytes"]})
        for n, meas in e2[a].items():
            if n not in t3[a]:
                pi, pv = int(n) * (c_app + sbar[a]), int(n) * (v_app + vbar[a])
                t3[a][n] = {"pred_issue": pi, "pred_verify": pv, "issue": meas["issue"]["mean"],
                            "verify": meas["verify"]["mean"], "issue_ci": meas["issue"]["ci"],
                            "err_issue": (pi - meas["issue"]["mean"]) / meas["issue"]["mean"],
                            "err_verify": (pv - meas["verify"]["mean"]) / meas["verify"]["mean"]}
    OUT["tabel3"] = {"c_app_us": c_app * 1e6, "v_app_us": v_app * 1e6, "rows": t3}

# ------------------------------------------------------------------ E3
e3 = RES.get("e3", {})
if e3:
    th = {}
    for t in PQ:
        d = e3[t]; tec, tt = d["0"]["mean"], d["100"]["mean"]; rows = {}
        for p in ("0", "25", "50", "75", "100"):
            pp = int(p) / 100; pred = 1 / ((1 - pp) / tec + pp / tt)
            rows[p] = {"meas": d[p]["mean"], "ci": d[p]["ci"], "pred": pred,
                       "err": (pred - d[p]["mean"]) / d[p]["mean"],
                       "in_ci": d[p]["ci"][0] <= pred <= d[p]["ci"][1]}
        th[t] = {"rows": rows, "drop": 1 - tt / tec, "max_err": max(abs(r["err"]) for r in rows.values()),
                 "pool": d["pool_unique"]}
    OUT["e3"] = th

# ------------------------------------------------------------------ E4
e4 = RES.get("e4", {})
if e4:
    t5 = {}
    for t in PQ:
        rows = {}
        for n, v in e4[t].items():
            n_ = int(n)
            rows[n] = {"total": v["total"]["mean"], "ci": v["total"]["ci"], "per_rec_ms": v["total"]["mean"] / n_ * 1e3,
                       "parts": v["parts_mean_s"], "before": v["bytes_before"], "after": v["bytes_after"],
                       "after_cbor": v["bytes_after_cbor"], "ratio": v["bytes_after"] / v["bytes_before"],
                       "add_per_rec": (v["bytes_after"] - v["bytes_before"]) / n_,
                       "sign_share": v["parts_mean_s"]["sign_s"] / v["total"]["mean"]}
        nmin = min(e4[t], key=int)
        per = rows[nmin]["total"] / int(nmin)
        ex = {"total_100k_s": per * 1e5, "per_rec_s": per,
              "before_100k": rows[nmin]["before"] / int(nmin) * 1e5, "after_100k": rows[nmin]["after"] / int(nmin) * 1e5,
              "after_cbor_100k": rows[nmin]["after_cbor"] / int(nmin) * 1e5,
              "mu_mig": 1 / per}
        if "100000" in rows:
            ex["measured_100k"] = rows["100000"]["total"]
            ex["err_extrap_from_min"] = (ex["total_100k_s"] - rows["100000"]["total"]) / rows["100000"]["total"]
        t5[t] = {"rows": rows, "extrap": ex}
    OUT["tabel5"] = t5

# ------------------------------------------------------------------ E5
e5 = RES.get("e5", {})
if e5:
    t4 = {}
    for s, row in e5["package"].items():
        t4[s] = {a: {k: v["mean"] for k, v in row[a].items() if isinstance(v, dict)} for a in row}
    OUT["tabel4"] = t4
    OUT["pubkey"] = e5["pubkey_bytes"]
    sv = e5["storage_variants"]
    OUT["storage_variants_mean"] = {t: {k: mean([r[t][k] for r in sv]) for k in sv[0][t]} for t in PQ}

# ------------------------------------------------------------------ Skenario E (batch)
eb = RES.get("e_batch", {})


def proof_len_sum(n, memo={1: 0}):
    if n in memo: return memo[n]
    k = 1 << ((n - 1).bit_length() - 1)
    memo[n] = n + proof_len_sum(k) + proof_len_sum(n - k)
    return memo[n]


def avg_proof_len(M): return proof_len_sum(M) / M


if eb:
    base = eb["per_item_baseline"]; tb = {}
    for ra in [ML, SS, SF, DUAL]:
        tb[ra] = {}
        for design in ("merkle", "chain"):
            d = eb[ra][design]; Ms = sorted(int(m) for m in d)
            x = np.array([1 / m for m in Ms]); y = np.array([d[str(m)]["issue_s_per_item"]["mean"] for m in Ms])
            T, a = np.polyfit(x, y, 1, w=1 / y)  # y = a + T/M, kuadrat terkecil galat relatif
            st = {m: d[str(m)]["storage"] for m in Ms}
            # model ukuran: item(M) = c0 + w*Lbar(M); batch record ~ konstan
            if design == "merkle":
                L = np.array([avg_proof_len(m) for m in Ms])
                wj, cj = np.polyfit(L, [st[m]["item_json"] for m in Ms], 1)
                wc, cc = np.polyfit(L, [st[m]["item_cbor"] for m in Ms], 1)
            else:
                wj = wc = 0.0; cj = mean([st[m]["item_json"] for m in Ms]); cc = mean([st[m]["item_cbor"] for m in Ms])
            bj = st[Ms[-1]]["batch_json"]; bcb = st[Ms[-1]]["batch_cbor"]
            rows = {}
            for m in Ms:
                v = d[str(m)]
                rows[str(m)] = {"issue_us": v["issue_s_per_item"]["mean"] * 1e6, "issue_ci_us": [x * 1e6 for x in v["issue_s_per_item"]["ci"]],
                                "auditA_us": v["auditA_s_per_item"]["mean"] * 1e6,
                                "lookupB_us": v["lookupB_s"]["mean"] * 1e6, "lookupB_cached_us": v["lookupB_cached_s"]["mean"] * 1e6,
                                "store_json": st[m]["per_item_json"], "store_cbor": st[m]["per_item_cbor"]}
                if "migrate_s_per_item" in v:
                    rows[str(m)]["migrate_us"] = v["migrate_s_per_item"]["mean"] * 1e6
                    rows[str(m)]["migrate_rounds_s"] = v["migrate_s_per_item"]["per_round"]
            tb[ra][design] = {"fit_a_us": a * 1e6, "fit_T_ms": T * 1e3, "size_model": {"wj": wj, "cj": cj, "wc": wc, "cc": cc,
                                                                                         "bj": bj, "bc": bcb}, "rows": rows}
    # model bersama: a_desain dibagi lintas algoritma akar, T per algoritma (kuadrat terkecil galat relatif)
    ALGR = [ML, SS, SF, DUAL]
    for design in ("merkle", "chain"):
        X, yv = [], []
        for j, ra in enumerate(ALGR):
            for m_, v in tb[ra][design]["rows"].items():
                r = [1.0] + [0.0] * len(ALGR); r[1 + j] = 1 / int(m_); X.append(r); yv.append(v["issue_us"])
        X = np.array(X); yv = np.array(yv); W = 1 / yv
        sol = np.linalg.lstsq(X * W[:, None], yv * W, rcond=None)[0]
        for j, ra in enumerate(ALGR):
            tb[ra][design]["fit_a_us"] = float(sol[0]); tb[ra][design]["fit_T_ms"] = float(sol[1 + j] / 1e3)
    base_us = {a: base[a]["issue_s_per_item"]["mean"] * 1e6 for a in base}
    base_store = {a: {"json": base[a]["pkg_json_mean"], "cbor": base[a]["pkg_cbor_mean"]} for a in base}

    def store_fn(ra, design, M, fmt):
        sm = tb[ra][design]["size_model"]
        L = avg_proof_len(M) if design == "merkle" else 0
        if fmt == "json": return sm["cj"] + sm["wj"] * L + sm["bj"] / M
        return sm["cc"] + sm["wc"] * L + sm["bc"] / M

    def time_fn(ra, design, M):
        return tb[ra][design]["fit_a_us"] + tb[ra][design]["fit_T_ms"] * 1e3 / M

    cross = {}
    for ra in [SS, SF, DUAL, ML]:
        cross[ra] = {}
        for design in ("merkle", "chain"):
            c = {}
            for ref in (ML, EC):
                a_ = tb[ra][design]["fit_a_us"]; T_ = tb[ra][design]["fit_T_ms"] * 1e3
                c[f"Mtime_vs_{ref}"] = (T_ / (base_us[ref] - a_)) if base_us[ref] > a_ else None
                for fmt in ("json", "cbor"):
                    ms = next((m for m in range(1, 1 << 16) if store_fn(ra, design, m, fmt) <= base_store[ref][fmt]), None)
                    c[f"Mstore_{fmt}_vs_{ref}"] = ms
            cross[ra][design] = c
    OUT["batch"] = {"tabel6": tb, "base_issue_us": base_us, "base_store": base_store, "crossover": cross}
    OUT["batch"]["store_at"] = {ra: {d: {str(m): {"json": store_fn(ra, d, m, "json"), "cbor": store_fn(ra, d, m, "cbor")}
                                        for m in (10, 100, 1000)} for d in ("merkle", "chain")} for ra in [ML, SS, SF, DUAL]}

# ------------------------------------------------------------------ Skenario F: CPU / downtime
def shape(h, R):
    a, b = (1 + 1 / R) / 2, (1 - 1 / R) / 2
    return a + b * math.cos(2 * math.pi * (h - ASUMSI["peak_hour"]) / 24)


def simulate(N, mu, th_ec, th_new, U_peak, strategy, u=None, R=None, C=None, feedback=True, max_days=3650):
    """Simulasi deterministik langkah 1 jam (mulai pukul 00.00), waktu selesai diinterpolasi di dalam jam terakhir.
    mu: rekaman/detik/core (laju migrasi); th_*: verifikasi/detik/core; U_peak: utilisasi jam puncak saat p=0."""
    R = R or ASUMSI["R_peak_trough"]; C = C or ASUMSI["C_cores"]; Umax = ASUMSI["U_max"]
    end_peak = U_peak * th_ec / th_new
    if strategy == "stw":
        dur = N / (C * mu); return {"days": dur / 86400, "downtime_h": dur / 3600, "end_peak_U": end_peak}
    sh = [shape(h + 0.5, R) for h in range(24)]
    allowed = set(sorted(range(24), key=lambda h: sh[h])[:u]) if strategy == "offpeak" else set(range(24))
    lam_peak = U_peak * C * th_ec
    n = 0.0; overload_h = 0
    for step in range(max_days * 24):
        h = step % 24
        p = n / N if feedback else 0.0
        thp = 1 / ((1 - p) / th_ec + p / th_new)
        Uv = lam_peak * sh[h] / (C * thp)
        if Uv > Umax: overload_h += 1
        head = max(0.0, Umax - Uv) if h in allowed else 0.0
        inc = head * C * mu * 3600
        if n + inc >= N:
            frac = (N - n) / inc
            return {"days": (step + frac) / 24, "downtime_h": 0.0, "end_peak_U": end_peak,
                    "overload_h": overload_h, "done": True}
        n += inc
    return {"days": float("inf"), "downtime_h": 0.0, "end_peak_U": end_peak, "overload_h": overload_h, "done": False}


if e3 and e4 and eb:
    params = {}
    for t in PQ:
        nmin = max(e4[t], key=int)  # skala terbesar yang diukur
        params[f"per-item {t}"] = {"mu": [int(nmin) / x for x in e4[t][nmin]["total"]["per_round"]],
                                   "th_new": e3[t]["100"]["per_round"]}
    for ra in (SS, DUAL):
        v = eb[ra]["merkle"]["1000"]
        mu_r = [1 / x for x in v["migrate_s_per_item"]["per_round"]]
        params[f"batch-Merkle M=1000 {ra}"] = {"mu": mu_r, "th_new": [1 / x for x in v["lookupB_cached_s"]["per_round"]]}
        params[f"batch-Merkle M=1000 {ra} tanpa cache"] = {"mu": mu_r, "th_new": [1 / x for x in v["lookupB_s"]["per_round"]]}
    rr = len(e3[PQ[0]]["0"]["per_round"])
    th_ec_rep = [mean(e3[t]["0"]["per_round"][i] for t in PQ) for i in range(rr)]
    nrep = min([rr] + [len(v["mu"]) for v in params.values()] + [len(v["th_new"]) for v in params.values()])
    sim = {}
    for name, pv in params.items():
        sim[name] = {"mu_mean": mean(pv["mu"]), "th_new_mean": mean(pv["th_new"]), "runs": {}}
        for N in ASUMSI["N"]:
            for U in ASUMSI["U_peak"]:
                for strat, u in [("stw", None), ("offpeak", 4), ("offpeak", 6), ("offpeak", 8), ("adaptive", None)]:
                    for pol, fbk in (("tunda", False), ("langsung", True)):
                        if strat == "stw" and pol == "langsung":
                            continue
                        reps = [simulate(N, pv["mu"][i], th_ec_rep[i], pv["th_new"][i], U, strat, u, feedback=fbk)
                                for i in range(nrep)]
                        key = f"N={int(N)}|U={U}|{strat}{'' if u is None else u}|{pol}"
                        days = [r["days"] for r in reps]
                        sim[name]["runs"][key] = {"days_mean": mean(days), "days_min": min(days), "days_max": max(days),
                                                  "downtime_h": mean(r["downtime_h"] for r in reps),
                                                  "end_peak_U": mean(r["end_peak_U"] for r in reps),
                                                  "overload_h": mean(r.get("overload_h", 0) for r in reps)}
        for R in ASUMSI["R_sensitivity"]:
            for pol, fbk in (("tunda", False), ("langsung", True)):
                reps = [simulate(1e8, pv["mu"][i], th_ec_rep[i], pv["th_new"][i], 0.5, "adaptive", None, R=R, feedback=fbk)["days"]
                        for i in range(nrep)]
                sim[name]["runs"][f"N=100000000|U=0.5|adaptive|{pol}|R={R}"] = {"days_mean": mean(reps)}
    OUT["sim_cpu"] = {"theta_ec_mean": mean(th_ec_rep), "replications": nrep, "results": sim}

# ------------------------------------------------------------------ Skenario F: storage budget
def peak_rolling(s0, s_new, K):
    """Salin-lalu-hapus per gelombang: puncak = max_k [k*s_new + (K-k+1)*s0]/K (per rekaman, relatif)."""
    return max((k * s_new + (K - k + 1) * s0) / K for k in range(1, K + 1)) / s0


if e5 and eb:
    sv = e5["storage_variants"]; stor = {}
    for t in PQ:
        reps = []
        for r in sv:
            v = r[t]; s0 = v["s0_json"]; row = {}
            row["Dual JSON (in-place)"] = v["dual_json"] / s0
            row["Dual CBOR (in-place)"] = max(1.0, v["dual_cbor"] / s0)
            for K in (1, ASUMSI["K_waves"], 100):
                row[f"Rolling K={K} + pruning, JSON"] = peak_rolling(s0, v["pqc_json"], K)
                row[f"Rolling K={K} + pruning, CBOR"] = peak_rolling(s0, v["pqc_cbor"], K)
            ra = t if t != ML else ML
            for design in ("merkle", "chain"):
                for fmt in ("json", "cbor"):
                    s_new = OUT["batch"]["store_at"][ra][design]["1000"][fmt] if ra in OUT["batch"]["store_at"] else None
                    # skala ukuran isi dataset replikasi terhadap dataset batch
                    scale = v["data"] / statistics.mean([v["data"] for v in [r[t] for r in sv]])
                    row[f"Batch {design} M=1000, {fmt.upper()}, K={ASUMSI['K_waves']}"] = peak_rolling(s0, s_new * scale, ASUMSI["K_waves"])
            row["cold_offload_ecdsa_bytes_per_rec"] = v["s0_json"] - v["data"] * 4 / 3
            reps.append(row)
        keys = reps[0].keys()
        stor[t] = {k: {"mean": mean([r[k] for r in reps]), "min": min(r[k] for r in reps), "max": max(r[k] for r in reps)} for k in keys}
        # M_min per anggaran untuk batch (JSON & CBOR, K=10)
        s0m = mean([r[t]["s0_json"] for r in sv]); mm = {}
        for design in ("merkle", "chain"):
            for fmt in ("json", "cbor"):
                for B in ASUMSI["budgets"]:
                    sm = OUT["batch"]["tabel6"][t]["merkle" if design == "merkle" else "chain"]["size_model"]
                    def sfn(M):
                        L = avg_proof_len(M) if design == "merkle" else 0
                        return (sm["cj"] + sm["wj"] * L + sm["bj"] / M) if fmt == "json" else (sm["cc"] + sm["wc"] * L + sm["bc"] / M)
                    mm[f"{design}|{fmt}|B={B}"] = next((M for M in range(1, 1 << 14) if peak_rolling(s0m, sfn(M), ASUMSI["K_waves"]) <= B), None)
        stor[t]["M_min"] = mm
    OUT["sim_storage"] = stor

# ------------------------------------------------------------------ uji paralel
if "e_par" in RES:
    OUT["par"] = {job: {"w1": RES["e_par"][job]["1"]["mean"], "w2": RES["e_par"][job]["2"]["mean"],
                        "speedup": RES["e_par"][job]["speedup"]} for job in ("migrasi", "verifikasi")}

# ------------------------------------------------------------------ E6
if "e6" in RES:
    OUT["e6"] = RES["e6"]

json.dump(OUT, open(os.path.join(HERE, "angka_paper.json"), "w"), indent=1, default=lambda o: float(o))
print("angka_paper.json ditulis; kunci:", list(OUT))

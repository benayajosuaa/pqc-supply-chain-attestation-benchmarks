"""Gambar 1-4 untuk paper (PNG 300 dpi, lebar satu kolom IEEE ~3,4 in).
Warna: slot kategorikal 1-4 palet referensi (tervalidasi), ditambah penanda & gaya garis
agar tetap terbaca saat dicetak hitam-putih."""
import json, os, sys, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

HERE = os.path.dirname(os.path.abspath(__file__))
A = json.load(open(os.path.join(HERE, "angka_paper.json")))
FIG = os.path.join(HERE, "fig"); os.makedirs(FIG, exist_ok=True)
fam = "Liberation Serif" if any("Liberation Serif" in f.name for f in font_manager.fontManager.ttflist) else "DejaVu Serif"
plt.rcParams.update({"font.family": fam, "font.size": 7.5, "axes.titlesize": 7.5, "axes.labelsize": 7.5,
                     "legend.fontsize": 6.5, "xtick.labelsize": 6.5, "ytick.labelsize": 6.5,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#666666",
                     "axes.linewidth": 0.6, "xtick.color": "#444444", "ytick.color": "#444444",
                     "grid.color": "#e6e6e6", "grid.linewidth": 0.6, "lines.linewidth": 1.4,
                     "savefig.dpi": 300, "savefig.bbox": "tight", "savefig.pad_inches": 0.02})
C1, C2, C3, C4 = "#257de0", "#f47230", "#00b894", "#f2a600"
GRAY, INK = "#8c8c8c", "#191919"
EC, ML, SS, SF = "ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"
DUAL = "dual(ML-DSA-44+SLH-128s)"
LBL = {ML: "ML-DSA-44", SS: "SLH-DSA-128s", SF: "SLH-DSA-128f", DUAL: "ML-DSA-44 + SLH-DSA-128s", EC: "ECDSA P-256"}
STY = {ML: (C1, "o", "-"), SS: (C2, "s", "--"), SF: (C3, "^", "-."), DUAL: (C4, "D", ":")}


def thousands(x, _=None):
    return f"{x:,.0f}".replace(",", ".")


# ---------------------------------------------------------------- Gambar 1: throughput campuran
def fig1():
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    for t in (ML, SS, SF):
        rows = A["e3"][t]["rows"]; ps = [0, 25, 50, 75, 100]
        y = [rows[str(p)]["meas"] for p in ps]
        lo = [rows[str(p)]["meas"] - rows[str(p)]["ci"][0] for p in ps]
        hi = [rows[str(p)]["ci"][1] - rows[str(p)]["meas"] for p in ps]
        c, m, ls = STY[t]
        ax.errorbar(ps, y, yerr=[lo, hi], fmt=m, color=c, ms=4, mec="white", mew=0.8, capsize=2, elinewidth=0.8,
                    label=LBL[t], zorder=3)
        tec, tt = rows["0"]["meas"], rows["100"]["meas"]
        xs = [i for i in range(0, 101)]
        ax.plot(xs, [1 / ((1 - x / 100) / tec + (x / 100) / tt) for x in xs], ls, color=c, lw=1.1, zorder=2)
        ax.annotate(LBL[t], (100, tt), xytext=(3, 0), textcoords="offset points", va="center", fontsize=6.3, color=INK)
    ax.set_xlabel("Proporsi paket PQC dalam beban verifikasi, p (%)")
    ax.set_ylabel("Throughput (verifikasi/detik/inti)")
    ax.yaxis.set_major_formatter(thousands); ax.grid(axis="y"); ax.set_xlim(-4, 128); ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_ylim(0, None)
    ax.legend(loc="lower center", frameon=False, handletextpad=0.3, ncol=3, bbox_to_anchor=(0.5, 1.0),
              columnspacing=1.0)
    fig.savefig(os.path.join(FIG, "fig1_throughput_campuran.png")); plt.close(fig)


# ---------------------------------------------------------------- Gambar 2: cross-over batch
def fig2():
    B = A["batch"]; tb = B["tabel6"]
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(3.4, 4.3))
    Ms = [2 ** k for k in range(0, 13)]
    for ra in (ML, SS, SF):
        a, T = tb[ra]["merkle"]["fit_a_us"], tb[ra]["merkle"]["fit_T_ms"] * 1e3
        c, m, ls = STY[ra]
        ax1.plot(Ms, [a + T / M for M in Ms], ls, color=c, label=f"Batch Merkle, akar {LBL[ra]}")
        pts = tb[ra]["merkle"]["rows"]
        ax1.plot([int(k) for k in pts], [v["issue_us"] for v in pts.values()], m, color=c, ms=4, mec="white", mew=0.8)
    for ref, ls in ((ML, (0, (4, 2))), (EC, (0, (1, 1.5)))):
        y = B["base_issue_us"][ref]
        ax1.axhline(y, color=GRAY, ls=ls, lw=1.0)
        if ref == EC:
            ax1.annotate("ECDSA per item", (Ms[0], y), xytext=(0, -2), textcoords="offset points", ha="left",
                         va="top", fontsize=6.2, color=INK)
        else:
            ax1.annotate("ML-DSA-44 per item", (Ms[-1], y), xytext=(0, 2), textcoords="offset points", ha="right",
                         va="bottom", fontsize=6.2, color=INK)
    ax1.set_xscale("log", base=2); ax1.set_yscale("log")
    ax1.set_ylabel("Waktu penerbitan per item (µs)"); ax1.grid(True, which="major")
    for ra in ():
        pts = tb[ra]["merkle"]["rows"]
        ax1.plot([int(k) for k in pts], [v["issue_us"] for v in pts.values()], "s", color=STY[ra][0], ms=3.2, mec="white",
                 mew=0.6, zorder=5)
    ax1.set_title("(a) Waktu teramortisasi", loc="left")
    ax1.legend(loc="upper right", frameon=False, fontsize=6.0)
    # (b) penyimpanan per item (JSON)
    st = []
    for ra, design, fmt, lab, (c, m, ls) in ((SS, "merkle", "json", "Merkle, akar SLH-DSA-128s (JSON)", STY[SS]),
                                             (SS, "chain", "json", "Hash-chain, akar SLH-DSA-128s (JSON)", (C3, "^", "-.")),
                                             (SS, "merkle", "cbor", "Merkle, akar SLH-DSA-128s (CBOR)", (C1, "o", ":"))):
        sm = tb[ra][design]["size_model"]
        def f(M):
            from analisis_helpers import avg_proof_len
            L = avg_proof_len(M) if design == "merkle" else 0
            return (sm["cj"] + sm["wj"] * L + sm["bj"] / M) if fmt == "json" else (sm["cc"] + sm["wc"] * L + sm["bc"] / M)
        ax2.plot(Ms, [f(M) for M in Ms], ls, color=c, label=lab)
    for ref, fmt, ls in ((ML, "json", (0, (4, 2))), (EC, "json", (0, (1, 1.5))), (SS, "json", (0, (6, 2, 1, 2)))):
        y = B["base_store"][ref][fmt]
        ax2.axhline(y, color=GRAY, ls=ls, lw=1.0)
        left = ref == EC
        ax2.annotate(f"{LBL[ref]} per item", (Ms[0] if left else Ms[-1], y), xytext=(0, -2 if left else 2),
                     textcoords="offset points", ha="left" if left else "right", va="top" if left else "bottom",
                     fontsize=6.2, color=INK)
    ax2.set_xscale("log", base=2); ax2.set_yscale("log")
    ax2.set_xlabel("Ukuran batch M (item per tanda tangan akar)")
    ax2.set_ylabel("Penyimpanan per item (byte)"); ax2.grid(True, which="major")
    from matplotlib.ticker import NullFormatter, FixedLocator
    ax2.yaxis.set_major_locator(FixedLocator([1500, 2000, 3000, 5000, 10000]))
    ax2.yaxis.set_minor_formatter(NullFormatter()); ax2.yaxis.set_major_formatter(thousands)
    ax2.set_ylim(1400, 14000)
    ax2.set_title("(b) Penyimpanan per item", loc="left")
    ax2.legend(loc="upper right", frameon=False, fontsize=5.8, bbox_to_anchor=(1.0, 0.92))
    for ax in (ax1, ax2):
        ax.set_xticks(Ms[::2]); ax.set_xticklabels([str(M) for M in Ms[::2]])
    fig.tight_layout(h_pad=0.8)
    fig.savefig(os.path.join(FIG, "fig2_crossover_batch.png")); plt.close(fig)


# ---------------------------------------------------------------- Gambar 3: durasi migrasi & feedback loop
def fig3():
    S = A["sim_cpu"]["results"]; C5 = "#ee7fac"
    designs = [(f"per-item {ML}", "Per item ML-DSA-44", C1), (f"per-item {SS}", "Per item SLH-DSA-128s", C2),
               (f"batch-Merkle M=1000 {SS}", "Batch Merkle M=1.000, akar SLH-DSA-128s", C3)]
    strats = [("stw|tunda", "Stop-the-\nworld*"), ("offpeak4|tunda", "Off-peak\nu=4"), ("offpeak6|tunda", "Off-peak\nu=6"),
              ("offpeak8|tunda", "Off-peak\nu=8"), ("adaptive|tunda", "Adaptif\ncutover\ntunda"),
              ("adaptive|langsung", "Adaptif\ncutover\nlangsung")]
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(3.4, 4.6), gridspec_kw={"height_ratios": [1.1, 1]})
    w = 0.27; top = 3000
    for j, (key, lab, c) in enumerate(designs):
        xs = [i + (j - 1) * w for i in range(len(strats))]
        for x, (s_, _) in zip(xs, strats):
            r = S[key]["runs"][f"N=100000000|U=0.5|{s_}"]
            y = r["days_mean"]
            if math.isinf(y):
                ax1.bar(x, top, width=w - 0.04, color="white", edgecolor=c, hatch="////", lw=0.6, zorder=3)
                ax1.annotate("∞", (x, top), xytext=(0, 1), textcoords="offset points", ha="center", fontsize=6.5, color=INK)
                continue
            ax1.bar(x, y, width=w - 0.04, color=c, zorder=3, label=lab if x == xs[0] else None)
            lo, hi = y - r["days_min"], r["days_max"] - y
            ax1.errorbar(x, y, yerr=[[lo], [hi]], fmt="none", ecolor=INK, elinewidth=0.5, capsize=1.2, zorder=4)
    ax1.set_yscale("log"); ax1.set_ylim(0.03, top * 3)
    ax1.set_xticks(range(len(strats))); ax1.set_xticklabels([s for _, s in strats], fontsize=5.8)
    ax1.set_ylabel("Durasi migrasi (hari)"); ax1.grid(axis="y", which="major", zorder=0)
    ax1.set_title("(a) N = 10⁸, C = 8 inti, beban puncak 50%", loc="left")
    ax1.legend(loc="upper left", frameon=False, fontsize=5.8)
    th_ec = A["sim_cpu"]["theta_ec_mean"]
    lines = [(f"per-item {ML}", "Per item ML-DSA-44", C1, "-"), (f"per-item {SS}", "Per item SLH-DSA-128s", C2, "--"),
             (f"per-item {SF}", "Per item SLH-DSA-128f", C4, "-."),
             (f"batch-Merkle M=1000 {SS} tanpa cache", "Batch Merkle, tanpa cache header", C5, (0, (1, 1.2))),
             (f"batch-Merkle M=1000 {SS}", "Batch Merkle, cache header", C3, (0, (5, 1.5)))]
    U = 0.5; ps = [i / 100 for i in range(101)]
    for key, lab, c, ls in lines:
        thn = S[key]["th_new_mean"]
        ax2.plot([p * 100 for p in ps], [U * th_ec * ((1 - p) / th_ec + p / thn) * 100 for p in ps], linestyle=ls,
                 color=c, lw=1.2, label=lab)
    ax2.axhline(80, color=INK, lw=0.8)
    ax2.annotate("U_max = 80%", (99, 80), xytext=(0, 2), textcoords="offset points", ha="right", fontsize=6.0, color=INK)
    ax2.set_yscale("log"); ax2.set_ylim(5, 800)
    ax2.set_yticks([10, 20, 50, 100, 200, 500]); ax2.set_yticklabels(["10", "20", "50", "100", "200", "500"])
    ax2.set_xlabel("Proporsi atestasi yang diverifikasi dengan bukti PQC, p (%)")
    ax2.set_ylabel("Utilisasi verifikasi jam puncak (%)"); ax2.grid(axis="y", which="major")
    ax2.set_title("(b) Feedback loop pada beban puncak 50%", loc="left")
    ax2.legend(loc="lower left", frameon=False, fontsize=5.6, ncol=1)
    fig.tight_layout(h_pad=0.6)
    fig.savefig(os.path.join(FIG, "fig3_durasi_feedback.png")); plt.close(fig)


# ---------------------------------------------------------------- Gambar 4: peak storage vs anggaran
def fig4():
    S = A["sim_storage"]; K = A["asumsi"]["K_waves"]
    strats = [("Dual JSON (in-place)", "Dual\nJSON"), ("Dual CBOR (in-place)", "Dual\nCBOR"),
              (f"Rolling K={K} + pruning, JSON", "Rolling\nJSON"), (f"Rolling K={K} + pruning, CBOR", "Rolling\nCBOR"),
              (f"Batch merkle M=1000, CBOR, K={K}", "Batch\nMerkle"), (f"Batch chain M=1000, CBOR, K={K}", "Batch\nchain")]
    fig, ax = plt.subplots(figsize=(3.4, 2.5)); w = 0.26
    for j, t in enumerate((ML, SS, SF)):
        c, _, _ = STY[t]
        ys = [S[t][k]["mean"] for k, _ in strats]
        lo = [y - S[t][k]["min"] for y, (k, _) in zip(ys, strats)]; hi = [S[t][k]["max"] - y for y, (k, _) in zip(ys, strats)]
        xs = [i + (j - 1) * w for i in range(len(strats))]
        ax.bar(xs, ys, width=w - 0.03, color=c, label=LBL[t], zorder=3)
        ax.errorbar(xs, ys, yerr=[lo, hi], fmt="none", ecolor=INK, elinewidth=0.5, capsize=1.2, zorder=4)
    for B in A["asumsi"]["budgets"]:
        ax.axhline(B, color=GRAY, lw=0.8, ls=(0, (3, 2)), zorder=2)
        ax.annotate(f"{B:.1f}×".replace(".", ","), (len(strats) - 0.42, B), xytext=(0, 1.5), textcoords="offset points",
                    va="bottom", ha="left", fontsize=6.2, color=INK)
    ax.set_xlim(-0.5, len(strats) + 0.1)
    ax.set_yscale("log"); ax.set_xticks(range(len(strats))); ax.set_xticklabels([s for _, s in strats], fontsize=6.0)
    ax.set_ylabel("Puncak penyimpanan S_peak / S₀"); ax.grid(axis="y", which="major", zorder=0)
    ax.set_yticks([0.5, 1, 1.5, 2, 3.5, 5, 10]); ax.set_yticklabels(["0,5", "1", "1,5", "2", "3,5", "5", "10"])
    ax.legend(loc="upper right", frameon=False, ncol=3, fontsize=6.0, bbox_to_anchor=(1.0, 1.12))
    fig.savefig(os.path.join(FIG, "fig4_storage_budget.png")); plt.close(fig)


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    for f in (fig1, fig2, fig3, fig4):
        f(); print("ok", f.__name__)

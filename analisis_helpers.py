"""Fungsi bantu bersama: panjang rata-rata bukti inklusi pohon Merkle RFC 6962/9162 untuk M daun."""
_memo = {1: 0}


def proof_len_sum(n):
    if n in _memo:
        return _memo[n]
    k = 1 << ((n - 1).bit_length() - 1)
    _memo[n] = n + proof_len_sum(k) + proof_len_sum(n - k)
    return _memo[n]


def avg_proof_len(M):
    return proof_len_sum(M) / M

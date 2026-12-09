"""Tests for Kyber512 matrix sampling (Parse / XOF).

Run with:  python -m pytest test_kyber.py -v
The sampler tests are pure Python. The Kyber512 integration tests need
SageMath and are skipped when it is not importable.
"""
import hashlib
from hashlib import shake_128

import pytest

from kyber_sampling import parse, sample_matrix_coeffs, xof, XOF_INITIAL_BYTES

N, Q, K = 256, 3329, 2          # Kyber512 defaults
OLD_XOF_BYTES = 64 * 3          # 64 * eta_1: the truncated budget the old code used


def coeff_digest(coeffs):
    return hashlib.sha3_256(b''.join(c.to_bytes(2, 'little') for c in coeffs)).hexdigest()


# Reference vectors for A (KeyGen orientation, A[i][j] = Parse(XOF(rho, j, i))),
# cross-checked against the independent kyber-py 1.2.0 implementation of the
# round-3 spec. Values: first 8 coeffs, last 4 coeffs, SHA3-256 of all 256
# coefficients as 16-bit little-endian.
REFERENCE = {
    bytes(32): {
        (0, 0): ([2944, 3017, 340, 1184, 3243, 1708, 2458, 2285], [3223, 2753, 355, 2067],
                 '4e91bf7be99d0a387b3ca6d6703fd156e6753fb97ea28c51449ea61e667ba0cc'),
        (0, 1): ([1389, 3170, 1440, 2480, 679, 1601, 3244, 1600], [2971, 2840, 3187, 2990],
                 '0c4c2d5d192d79daf1393067b3030b841c232cb29308f6c81e12b492602ea3fa'),
        (1, 0): ([3236, 77, 320, 991, 2431, 3064, 1471, 615], [2915, 3308, 256, 2238],
                 'e76898bb45b2a114f8bc534a1e0153ae8e29e391452527599985f0584af84211'),
        (1, 1): ([2635, 295, 3315, 960, 2041, 2368, 1607, 1315], [2424, 2858, 2861, 2863],
                 'e4f2cf3f6f473cb65d4dfaadc05c2966eb4a04a93f1138c6f44c87ed34859781'),
    },
    bytes(range(32)): {
        (0, 0): ([481, 1919, 1434, 2359, 327, 1066, 3001, 649], [1926, 2513, 2367, 3216],
                 'bc176defc05b9225a7855bc1884abd69efe3d6ec9b665b6a1ee5a34064c0fe95'),
        (0, 1): ([797, 993, 161, 6, 2608, 2385, 2096, 2661], [1419, 79, 5, 2013],
                 'd73284a8b813ec53adde2793ad12289d49cac81c873c65f05e5952b4b15ee19c'),
        (1, 0): ([2512, 1187, 75, 2259, 2131, 1317, 940, 936], [2850, 3236, 1269, 855],
                 'd09ad668605869643147db8c25f3b127554e37711a6f061ae2db8a3fa2fbc507'),
        (1, 1): ([2527, 690, 1729, 2539, 1892, 465, 1928, 1329], [762, 131, 2050, 2073],
                 '84b42883cc660a6f1cca236b4bc3405e986713f7a5cd037405fbd413fec63942'),
    },
}


class RecordingStream:
    """Wraps a byte stream, recording every digest() length requested."""

    def __init__(self, data_fn):
        self.data_fn = data_fn
        self.requests = []

    def digest(self, length):
        self.requests.append(length)
        return self.data_fn(length)


def spec_parse(byte_stream, n=N, q=Q):
    """Literal transcription of round-3 Algorithm 1 over a fixed byte string."""
    i = j = 0
    a = [None] * n
    while j < n:
        d1 = byte_stream[i] + 256 * (byte_stream[i + 1] % 16)
        d2 = (byte_stream[i + 1] // 16) + 16 * byte_stream[i + 2]
        if d1 < q:
            a[j] = d1
            j += 1
        if d2 < q and j < n:
            a[j] = d2
            j += 1
        i += 3
    return a


# ---------------------------------------------------------------------------
# Pure-Python sampler tests
# ---------------------------------------------------------------------------

def test_old_byte_budget_cannot_fill_polynomial():
    # Documents the bug: 192 bytes = 64 triples -> at most 128 coefficients.
    assert (OLD_XOF_BYTES // 3) * 2 < N


@pytest.mark.parametrize("rho", list(REFERENCE), ids=["zeros", "counting"])
def test_matrix_matches_reference_vectors(rho):
    A = sample_matrix_coeffs(rho, K)
    for (i, j), (head, tail, digest) in REFERENCE[rho].items():
        assert len(A[i][j]) == N
        assert A[i][j][:8] == head
        assert A[i][j][-4:] == tail
        assert coeff_digest(A[i][j]) == digest


@pytest.mark.parametrize("rho", list(REFERENCE), ids=["zeros", "counting"])
def test_transpose_orientation(rho):
    A = sample_matrix_coeffs(rho, K)
    At = sample_matrix_coeffs(rho, K, transpose=True)
    for i in range(K):
        for j in range(K):
            assert At[i][j] == A[j][i]


def test_every_coefficient_populated_by_sampler():
    # Run the spec transcription over a long prefix with a None sentinel:
    # every slot must be written by an accepted candidate, never left default.
    for seed in range(20):
        rho = hashlib.sha3_256(seed.to_bytes(4, 'little')).digest()
        for i in range(K):
            for j in range(K):
                ref = spec_parse(xof(rho, j, i).digest(4096))
                assert None not in ref
                assert parse(xof(rho, j, i)) == ref
                assert all(0 <= c < Q for c in ref)


def test_stream_extended_when_initial_squeeze_exhausted():
    # Prefix of 0xFF bytes: every candidate is 4095 >= q and is rejected, so
    # the initial squeeze is fully consumed and the stream must be extended.
    reject_prefix = b'\xff' * XOF_INITIAL_BYTES
    tail = shake_128(b'tail').digest(4096)
    stream = RecordingStream(lambda n: (reject_prefix + tail)[:n])

    coeffs = parse(stream)

    assert len(coeffs) == N
    assert len(stream.requests) > 1, "parse never asked for more XOF output"
    assert stream.requests == sorted(stream.requests)
    assert stream.requests[0] == XOF_INITIAL_BYTES
    assert coeffs == spec_parse(tail)


def test_never_returns_partial_vector_on_short_stream():
    # A stream that cannot supply what is asked for must raise, not pad zeros.
    stream = RecordingStream(lambda n: b'\x00' * min(n, OLD_XOF_BYTES))
    with pytest.raises(ValueError):
        parse(stream)


def test_real_xof_uses_more_than_old_budget():
    rho = bytes(range(32))
    stream = RecordingStream(lambda n: xof(rho, 0, 0).digest(n))
    coeffs = parse(stream)
    assert len(coeffs) == N
    assert stream.requests[-1] > OLD_XOF_BYTES
    # Uniform over [0, q): a zero-forced tail would show ~128+ zeros.
    assert coeffs.count(0) < 5


# ---------------------------------------------------------------------------
# Kyber512 integration tests (need SageMath)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def kyber():
    pytest.importorskip("sage.all")
    from kyber import Kyber512
    return Kyber512()


@pytest.mark.parametrize("rho", list(REFERENCE), ids=["zeros", "counting"])
def test_kyber_parse_matches_reference(kyber, rho):
    for (i, j), (head, tail, digest) in REFERENCE[rho].items():
        a_hat = kyber._Kyber512__parse(kyber._Kyber512__XOF(rho, j, i))
        a = kyber._Kyber512__NTT_inv(a_hat)
        coeffs = [int(a[t]) for t in range(N)]
        assert coeffs[:8] == head
        assert coeff_digest(coeffs) == digest


def test_kyber_cpapke_roundtrip(kyber):
    pk, sk = kyber.generate_key()
    m = b"I love Cryptography!".ljust(32, b'\0')
    c = kyber.encrypt(pk, m, bytes(32))
    assert kyber.decrypt(sk, c) == m


def test_kyber_kem_roundtrip(kyber):
    pk, sk = kyber.ccakem_generate_key()
    c, k1 = kyber.ccakem_encrypt(pk)
    assert kyber.ccakem_decrypt(c, sk) == k1

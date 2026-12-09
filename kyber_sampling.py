"""Pure-Python uniform sampling for Kyber's public matrix A.

Kept free of Sage imports so the sampler can be tested on its own.
"""
from hashlib import shake_128

# SHAKE-128 rate in bytes. The reference implementation squeezes whole blocks.
XOF_BLOCK_BYTES = 168
# Initial squeeze: 3 blocks (504 bytes = 168 candidate triples, up to 336
# candidates), enough for n = 256 with overwhelming probability.
XOF_INITIAL_BYTES = 3 * XOF_BLOCK_BYTES


def xof(rho, i, j):
    """XOF(rho, i, j) = SHAKE-128(rho || i || j), as an unbounded stream."""
    return shake_128(rho + int(i).to_bytes(1, 'little') + int(j).to_bytes(1, 'little'))


def parse(stream, n=256, q=3329):
    """Parse (Kyber round-3 spec, Algorithm 1) via rejection sampling.

    `stream` is any object with a SHAKE-style `digest(length)` method that
    returns the first `length` bytes of an unbounded output stream. More output
    is requested whenever the bytes seen so far run out, so the result always
    holds exactly n accepted coefficients in [0, q). It never returns a
    partially filled vector.
    """
    coeffs = []
    buf = b''
    pos = 0
    out_len = XOF_INITIAL_BYTES
    while len(coeffs) < n:
        if pos + 3 > len(buf):
            if buf:
                out_len += XOF_BLOCK_BYTES
            buf = stream.digest(out_len)
            if len(buf) < out_len:
                raise ValueError("XOF stream returned fewer bytes than requested")
            continue
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 < q:
            coeffs.append(d1)
        if d2 < q and len(coeffs) < n:
            coeffs.append(d2)
    return coeffs


def sample_matrix_coeffs(rho, k, transpose=False, n=256, q=3329):
    """Coefficient lists of the k x k matrix generated from seed rho.

    Entry [i][j] is Parse(XOF(rho, j, i)), or Parse(XOF(rho, i, j)) when
    transpose is True (the spec's KeyGen and Enc respectively).
    """
    return [[parse(xof(rho, i, j) if transpose else xof(rho, j, i), n, q)
             for j in range(k)] for i in range(k)]

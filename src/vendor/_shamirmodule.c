// CPython binding over the vendored bc-shamir (Blockchain Commons), audited by
// Radically Open Security in September 2021.
//
// Why a native extension rather than a pure-Python Shamir:
//  - PyCryptodome's SecretSharing only accepts a 16-byte secret (GF(2^128)), so a
//    32-byte AES-256 key had to be split into two independent sharings and glued
//    back together. bc-shamir takes 16..32 bytes directly, so the key is one
//    sharing again.
//  - A share corrupted by a single byte used to rebuild a wrong key in silence.
//    bc-shamir embeds 4 bytes of HMAC-SHA256 digest per sharing and reports the
//    mismatch, with a 2^-32 false-negative rate.
//
// The secret never becomes a Python object on this path: callers pass writable
// buffers, the C code fills them, and the buffers are wiped by the caller. That
// is the whole point of doing this in C, so do not "simplify" the buffer
// protocol usage below into PyBytes_FromStringAndSize.

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <string.h>
#include <errno.h>
#include <sys/random.h>

#include "bc-shamir/shamir.h"
#include "bc-shamir/shamir-constants.h"

// bc-shamir asks the caller to supply randomness rather than picking a source
// itself, which is the right call: the library never guesses.
//
// The entropy comes from the getrandom(2) syscall, straight into bc-shamir's
// buffer. An earlier version went through fopen/fread on /dev/urandom: stdio
// then copied the polynomial coefficients into its own FILE buffer, which
// fclose hands back to malloc without wiping. One coefficient plus one share is
// enough to rebuild the key, so no intermediate copy is acceptable here.
//
// A failure must never fall back to a weaker source. Coldcard shipped five years
// of deterministic seeds because a #ifndef/#if slip silently demoted its RNG to a
// software PRNG; so this sets a flag the caller checks, and the caller raises.
// The flag lives on the caller's stack and travels through ctx: a global would
// be shared by two splits running at once, since the GIL is released.
static void _random_generator(uint8_t *out, size_t count, void *ctx) {
    int *failed = (int *)ctx;
    size_t got = 0;
    while (got < count) {
        ssize_t n = getrandom(out + got, count - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        got += (size_t)n;
    }
    if (got != count) {
        *failed = 1;
        memset(out, 0, count);
    }
}

static const char *shamir_strerror(int32_t code) {
    switch (code) {
        case SHAMIR_ERROR_SECRET_TOO_LONG:
            return "secret is longer than 32 bytes";
        case SHAMIR_ERROR_TOO_MANY_SHARES:
            return "share count exceeds 16";
        case SHAMIR_ERROR_INTERPOLATION_FAILURE:
            return "interpolation failed";
        case SHAMIR_ERROR_CHECKSUM_FAILURE:
            return "share digest mismatch: at least one share is corrupted or "
                   "belongs to a different secret";
        case SHAMIR_ERROR_SECRET_TOO_SHORT:
            return "secret is shorter than 16 bytes";
        case SHAMIR_ERROR_SECRET_NOT_EVEN_LEN:
            return "secret length must be even";
        case SHAMIR_ERROR_INVALID_THRESHOLD:
            return "threshold must satisfy 1 <= threshold <= share_count";
        default:
            return "unknown shamir error";
    }
}

// split_secret(threshold, share_count, secret_buf, out_buf) -> share_count
//
// secret_buf: readable buffer, 16..32 bytes, even length.
// out_buf:    writable buffer of exactly share_count * len(secret) bytes. Shares
//             land contiguously, share i at out_buf[i*n:(i+1)*n], and the x
//             coordinate of share i is i.
static PyObject *py_split_secret(PyObject *self, PyObject *args) {
    (void)self;
    unsigned char threshold, share_count;
    Py_buffer secret, out;

    if (!PyArg_ParseTuple(args, "bby*w*", &threshold, &share_count, &secret, &out)) {
        return NULL;
    }

    PyObject *result = NULL;
    const Py_ssize_t needed = (Py_ssize_t)share_count * secret.len;

    if (out.len < needed) {
        PyErr_Format(PyExc_ValueError,
                     "output buffer too small: need %zd bytes, got %zd",
                     needed, out.len);
        goto done;
    }

    int32_t rc;
    int entropy_failed = 0;
    Py_BEGIN_ALLOW_THREADS
    rc = split_secret(threshold, share_count,
                      (const uint8_t *)secret.buf, (uint32_t)secret.len,
                      (uint8_t *)out.buf, &entropy_failed, _random_generator);
    Py_END_ALLOW_THREADS

    // Checked before rc: shares built on a failed entropy read are predictable,
    // which is worse than any error split_secret itself could report.
    if (entropy_failed) {
        memset(out.buf, 0, (size_t)out.len);
        PyErr_SetString(PyExc_OSError,
                        "getrandom() failed; refusing to "
                        "generate shares from a degraded random source");
        goto done;
    }

    if (rc < 0) {
        // Wipe whatever was written before the failure: a partial sharing is
        // still key-derived material.
        memset(out.buf, 0, (size_t)out.len);
        PyErr_SetString(PyExc_ValueError, shamir_strerror(rc));
        goto done;
    }

    result = PyLong_FromLong((long)rc);

done:
    PyBuffer_Release(&secret);
    PyBuffer_Release(&out);
    return result;
}

// recover_secret(x_indices, shares, out_buf) -> number of bytes written
//
// x_indices: sequence of ints, the x coordinate of each supplied share.
// shares:    sequence of readable buffers, all the same length.
// out_buf:   writable buffer, at least as long as one share.
static PyObject *py_recover_secret(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *x_obj, *shares_obj;
    Py_buffer out;

    if (!PyArg_ParseTuple(args, "OOw*", &x_obj, &shares_obj, &out)) {
        return NULL;
    }

    PyObject *result = NULL;
    PyObject *x_seq = NULL, *shares_seq = NULL;
    Py_buffer *bufs = NULL;
    uint8_t *x = NULL;
    const uint8_t **ptrs = NULL;
    Py_ssize_t count = 0, acquired = 0;

    // PySequence_Tuple, not PySequence_Fast: the latter is excluded from the
    // limited API, and abi3 is what keeps one compiled artifact valid across
    // interpreter versions for the offline install.
    x_seq = PySequence_Tuple(x_obj);
    if (x_seq == NULL) goto done;
    shares_seq = PySequence_Tuple(shares_obj);
    if (shares_seq == NULL) goto done;

    count = PyTuple_Size(shares_seq);
    if (count < 0) goto done;
    if (PyTuple_Size(x_seq) != count) {
        PyErr_SetString(PyExc_ValueError,
                        "x_indices and shares must have the same length");
        goto done;
    }
    if (count < 1 || count > SHAMIR_MAX_SHARE_COUNT) {
        PyErr_Format(PyExc_ValueError,
                     "share count must be between 1 and %d, got %zd",
                     SHAMIR_MAX_SHARE_COUNT, count);
        goto done;
    }

    bufs = PyMem_Calloc((size_t)count, sizeof(Py_buffer));
    x = PyMem_Calloc((size_t)count, sizeof(uint8_t));
    ptrs = PyMem_Calloc((size_t)count, sizeof(const uint8_t *));
    if (bufs == NULL || x == NULL || ptrs == NULL) {
        PyErr_NoMemory();
        goto done;
    }

    Py_ssize_t share_len = -1;
    for (Py_ssize_t i = 0; i < count; ++i) {
        PyObject *xi = PyTuple_GetItem(x_seq, i);
        if (xi == NULL) goto done;
        long xv = PyLong_AsLong(xi);
        if (xv == -1 && PyErr_Occurred()) goto done;
        if (xv < 0 || xv > 255) {
            PyErr_Format(PyExc_ValueError,
                         "x index out of range (0..255): %ld", xv);
            goto done;
        }
        x[i] = (uint8_t)xv;

        PyObject *item = PyTuple_GetItem(shares_seq, i);
        if (item == NULL) goto done;
        if (PyObject_GetBuffer(item, &bufs[i], PyBUF_SIMPLE) < 0) goto done;
        acquired = i + 1;

        if (share_len < 0) {
            share_len = bufs[i].len;
        } else if (bufs[i].len != share_len) {
            PyErr_SetString(PyExc_ValueError,
                            "all shares must have the same length");
            goto done;
        }
        ptrs[i] = (const uint8_t *)bufs[i].buf;
    }

    if (share_len < SHAMIR_MIN_SECRET_SIZE || share_len > SHAMIR_MAX_SECRET_SIZE) {
        PyErr_Format(PyExc_ValueError,
                     "share length must be between %d and %d bytes, got %zd",
                     SHAMIR_MIN_SECRET_SIZE, SHAMIR_MAX_SECRET_SIZE, share_len);
        goto done;
    }
    if (out.len < share_len) {
        PyErr_Format(PyExc_ValueError,
                     "output buffer too small: need %zd bytes, got %zd",
                     share_len, out.len);
        goto done;
    }

    int32_t rc;
    Py_BEGIN_ALLOW_THREADS
    rc = recover_secret((uint8_t)count, x, ptrs, (uint32_t)share_len,
                        (uint8_t *)out.buf);
    Py_END_ALLOW_THREADS

    if (rc < 0) {
        // On a digest mismatch the buffer holds an interpolation of the wrong
        // shares. Zero it so a caller that ignores the exception cannot use it.
        memset(out.buf, 0, (size_t)out.len);
        PyErr_SetString(PyExc_ValueError, shamir_strerror(rc));
        goto done;
    }

    result = PyLong_FromLong((long)rc);

done:
    for (Py_ssize_t i = 0; i < acquired; ++i) {
        PyBuffer_Release(&bufs[i]);
    }
    PyMem_Free(bufs);
    PyMem_Free(x);
    PyMem_Free(ptrs);
    Py_XDECREF(x_seq);
    Py_XDECREF(shares_seq);
    PyBuffer_Release(&out);
    return result;
}

static PyMethodDef methods[] = {
    {"split_secret", py_split_secret, METH_VARARGS,
     "split_secret(threshold, share_count, secret, out) -> int"},
    {"recover_secret", py_recover_secret, METH_VARARGS,
     "recover_secret(x_indices, shares, out) -> int"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT,
    "src.vendor._shamir",
    "Thin binding over the audited bc-shamir C implementation.",
    -1,
    methods,
    NULL, NULL, NULL, NULL
};

PyMODINIT_FUNC PyInit__shamir(void) {
    PyObject *m = PyModule_Create(&moduledef);
    if (m == NULL) return NULL;
    PyModule_AddIntConstant(m, "MAX_SHARE_COUNT", SHAMIR_MAX_SHARE_COUNT);
    PyModule_AddIntConstant(m, "MIN_SECRET_SIZE", SHAMIR_MIN_SECRET_SIZE);
    PyModule_AddIntConstant(m, "MAX_SECRET_SIZE", SHAMIR_MAX_SECRET_SIZE);
    return m;
}

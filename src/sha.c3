module dexscope::sha;
import dexscope::sys;

// SHA-256 murni (FIPS 180-4), tanpa dependensi.

const uint[64] K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

fn uint rotr(uint x, uint n) @inline
{
    return (x >> n) | (x << (32 - n));
}

fn void compress(uint* h, char* p)
{
    uint[64] w;
    for (uint i = 0; i < 16; i++)
    {
        w[i] = ((uint)p[i * 4] << 24) | ((uint)p[i * 4 + 1] << 16) | ((uint)p[i * 4 + 2] << 8) | (uint)p[i * 4 + 3];
    }
    for (uint i = 16; i < 64; i++)
    {
        uint s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint a = h[0]; uint b = h[1]; uint c = h[2]; uint d = h[3];
    uint e = h[4]; uint f = h[5]; uint g = h[6]; uint hh = h[7];
    for (uint i = 0; i < 64; i++)
    {
        uint s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint ch = (e & f) ^ ((~e) & g);
        uint t1 = hh + s1 + ch + K[i] + w[i];
        uint s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint mj = (a & b) ^ (a & c) ^ (b & c);
        uint t2 = s0 + mj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

fn String sha256_hex(char[] data)
{
    uint[8] h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    usz full = data.len / 64;
    for (usz i = 0; i < full; i++) compress(&h[0], data.ptr + i * 64);

    char[128] tail;
    usz rem = data.len % 64;
    for (usz i = 0; i < rem; i++) tail[i] = data[full * 64 + i];
    tail[rem] = 0x80;
    usz padlen = rem < 56 ? 64 : 128;
    ulong bits = (ulong)data.len * 8;
    for (uint i = 0; i < 8; i++) tail[padlen - 1 - i] = (char)((bits >> (8 * i)) & 0xFF);
    compress(&h[0], &tail[0]);
    if (padlen == 128) compress(&h[0], &tail[64]);

    String out = "";
    for (uint i = 0; i < 8; i++) out = sys::cat(out, sys::htoa(h[i], 8));
    return out;
}

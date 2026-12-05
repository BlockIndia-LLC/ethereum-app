# Checks a BIP-340 Schnorr signature (secp256k1) on its own: plain big-number arithmetic,
# no code shared with the board firmware. Nothing to install.
# Usage: pwsh -File tools\bip340-verify.ps1 -PublicKey <32 bytes hex> -MessageHex <hex> -Signature <64 bytes hex>
param([Parameter(Mandatory)][string]$PublicKey, [Parameter(Mandatory)][string]$MessageHex, [Parameter(Mandatory)][string]$Signature)

Add-Type -ReferencedAssemblies System.Runtime.Numerics, System.Security.Cryptography, System.Linq, System.Collections -TypeDefinition @"
using System;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
public static class Bip340 {
    static BigInteger H(string h) { return BigInteger.Parse("0" + h, System.Globalization.NumberStyles.AllowHexSpecifier); }
    static readonly BigInteger P = H("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
    static readonly BigInteger N = H("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    static readonly BigInteger GX = H("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
    static readonly BigInteger GY = H("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8");
    static BigInteger M(BigInteger a, BigInteger m) { var r = a % m; return r.Sign < 0 ? r + m : r; }
    static byte[] Bytes(string h) { return Enumerable.Range(0, h.Length / 2).Select(i => Convert.ToByte(h.Substring(i * 2, 2), 16)).ToArray(); }
    static BigInteger Int(byte[] b) { return new BigInteger(b.Reverse().Concat(new byte[] { 0 }).ToArray()); }
    // a point is {x, y}; null is the point at infinity
    static BigInteger[] Add(BigInteger[] a, BigInteger[] b) {
        if (a == null) return b; if (b == null) return a;
        BigInteger l;
        if (a[0] == b[0]) {
            if (a[1] != b[1]) return null;
            l = M(3 * a[0] * a[0] * BigInteger.ModPow(2 * a[1], P - 2, P), P);
        } else l = M((b[1] - a[1]) * BigInteger.ModPow(M(b[0] - a[0], P), P - 2, P), P);
        var x = M(l * l - a[0] - b[0], P);
        return new[] { x, M(l * (a[0] - x) - a[1], P) };
    }
    static BigInteger[] Mul(BigInteger[] p, BigInteger k) {
        BigInteger[] r = null;
        for (int i = 0; i < 256; i++) { if (!(k >> i).IsEven) r = Add(r, p); p = Add(p, p); }
        return r;
    }
    public static string Verify(string pkHex, string msgHex, string sigHex) {
        byte[] pk = Bytes(pkHex), msg = Bytes(msgHex), sig = Bytes(sigHex);
        if (pk.Length != 32 || sig.Length != 64) return "INVALID wrong lengths";
        var x = Int(pk);
        if (x >= P) return "INVALID public key out of range";
        var c = M(BigInteger.ModPow(x, 3, P) + 7, P);
        var y = BigInteger.ModPow(c, (P + 1) / 4, P);
        if (M(y * y, P) != c) return "INVALID public key is not on the curve";
        if (!y.IsEven) y = P - y;
        var r = Int(sig.Take(32).ToArray()); var s = Int(sig.Skip(32).ToArray());
        if (r >= P || s >= N) return "INVALID r or s out of range";
        using (var sha = SHA256.Create()) {
            var t = sha.ComputeHash(System.Text.Encoding.ASCII.GetBytes("BIP0340/challenge"));
            var e = M(Int(sha.ComputeHash(t.Concat(t).Concat(sig.Take(32)).Concat(pk).Concat(msg).ToArray())), N);
            var R = Add(Mul(new[] { GX, GY }, s), Mul(new[] { x, y }, N - e));
            if (R == null || !R[1].IsEven || R[0] != r) return "INVALID signature does not match";
        }
        return "VALID";
    }
}
"@
$result = [Bip340]::Verify($PublicKey, $MessageHex, $Signature)
Write-Output $result
if ($result -ne 'VALID') { exit 1 }

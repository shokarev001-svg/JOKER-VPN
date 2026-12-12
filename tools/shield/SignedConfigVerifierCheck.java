package com.v2ray.ang.joker.shield;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;

public final class SignedConfigVerifierCheck {
    private static int checks;
    interface Test { void run() throws Exception; }
    static void reject(Test test) throws Exception {
        try { test.run(); } catch (GeneralSecurityException expected) { checks++; return; }
        throw new AssertionError("Invalid envelope accepted");
    }
    static void check(boolean value) {
        if (!value) throw new AssertionError("Check failed");
        checks++;
    }
    static byte[] sign(KeyPair key, long v, long i, long e, byte[] p) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(key.getPrivate());
        s.update(SignedConfigVerifier.signingBytes(v, i, e, p));
        return s.sign();
    }
    public static void main(String[] args) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072);
        KeyPair trusted = gen.generateKeyPair();
        KeyPair other = gen.generateKeyPair();
        RSAPublicKey key = (RSAPublicKey) trusted.getPublic();
        byte[] p = {1, 2, 3};
        long n = 1000000, i = n - 10, e = n + 60, v = 2;
        byte[] sig = sign(trusted, v, i, e, p);
        byte[] out = SignedConfigVerifier.verify(key, 1, n, v, i, e, p, sig);
        check(Arrays.equals(p, out));
        check(out != p);
        reject(() -> SignedConfigVerifier.verify(key, 2, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 3, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, e, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, n + 1, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, i + 604801, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v + 1, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i - 1, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e + 1, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, new byte[]{1, 2, 4}, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, p, new byte[sig.length]));
        reject(() -> SignedConfigVerifier.verify((RSAPublicKey) other.getPublic(), 1, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, new byte[0], sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, new byte[262145], sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, p, new byte[1]));
        reject(() -> SignedConfigVerifier.verify(null, 1, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, -1, n, v, i, e, p, sig));
        gen.initialize(2048);
        RSAPublicKey weak = (RSAPublicKey) gen.generateKeyPair().getPublic();
        reject(() -> SignedConfigVerifier.verify(weak, 1, n, v, i, e, p, sig));
        check(Arrays.equals(p, SignedConfigVerifier.verify(key, 0, n, v, i, e, p, sig)));
        // Boundary and ownership checks for the authenticated configuration snapshot.
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, null, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, p, null));
        reject(() -> SignedConfigVerifier.verify(key, 1, -1, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, -1, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, i, p, sig));
        byte[] boundary = new byte[256 * 1024];
        boundary[boundary.length - 1] = 42;
        long maxExpiry = i + 604800;
        byte[] boundarySig = sign(trusted, v, i, maxExpiry, boundary);
        byte[] boundaryOut = SignedConfigVerifier.verify(key, 1, n, v, i, maxExpiry, boundary, boundarySig);
        check(Arrays.equals(boundary, boundaryOut));
        boundary[boundary.length - 1] = 43;
        check(boundaryOut[boundaryOut.length - 1] == 42);
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, maxExpiry, boundary, boundarySig));
        byte[] one = {7};
        byte[] oneSig = sign(trusted, v, n, n + 1, one);
        check(Arrays.equals(one, SignedConfigVerifier.verify(key, 1, n, v, n, n + 1, one, oneSig)));
        reject(() -> SignedConfigVerifier.verify(key, 1, n + 1, v, n, n + 1, one, oneSig));
        byte[] modifiedSignature = sig.clone();
        modifiedSignature[0] ^= 1;
        reject(() -> SignedConfigVerifier.verify(key, 1, n, v, i, e, p, modifiedSignature));
        reject(() -> SignedConfigVerifier.verify(key, Long.MAX_VALUE, n, v, i, e, p, sig));
        // A restart may reauthenticate only the exact committed version.
        check(Arrays.equals(p, SignedConfigVerifier.verifyCommitted(key, v, n, v, i, e, p, sig)));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, v + 1, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, v - 1, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, 0, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, Long.MIN_VALUE, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, v, e, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted(key, v, n, v, i, e, new byte[]{9}, sig));
        reject(() -> SignedConfigVerifier.verifyCommitted((RSAPublicKey) other.getPublic(), v, n, v, i, e, p, sig));
        reject(() -> SignedConfigVerifier.verify(key, v, n, v, i, e, p, sig));
        String digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String roster = "JOKER-RESERVE-V1\nscope=lab\nnode=a:" + digest + "\nnode=b:" + digest + "\n";
        byte[] rosterBytes = roster.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        ConfigEnvelopeRecord record = new ConfigEnvelopeRecord(v, i, e, rosterBytes,
                sign(trusted, v, i, e, rosterBytes));
        SignedReserveRoster verified = SignedReserveRoster.verify(key, v, n, "lab", record);
        check(verified.nodes().size() == 2 && digest.equals(verified.nodes().get("a")));
        check(verified.version == v && verified.expires == e);
        try { verified.nodes().clear(); throw new AssertionError("Mutable roster"); }
        catch (UnsupportedOperationException expected) { checks++; }
        reject(() -> SignedReserveRoster.verify(key, v, n, "other", record));
        reject(() -> SignedReserveRoster.verify(key, v + 1, n, "lab", record));
        reject(() -> SignedReserveRoster.verify(key, v, e, "lab", record));
        reject(() -> SignedReserveRoster.verify((RSAPublicKey) other.getPublic(), v, n, "lab", record));
        reject(() -> SignedReserveRoster.verify(key, v, n, "lab", new ConfigEnvelopeRecord(
                v, i, e, roster.replace("node=b:", "node=c:").getBytes(java.nio.charset.StandardCharsets.US_ASCII), record.signature())));
        for (String invalid : new String[] {
                roster.replace("node=b:", "node=a:"),
                roster.replace("node=b:" + digest + "\n", ""),
                roster.replace("node=b:", "endpoint=b:"),
                roster.substring(0, roster.length() - 1),
                roster.replace("scope=lab", "scope=lab\nscope=lab"),
                roster.replace("node=b:", "node=b!:"),
                roster.replace(digest, "1234"),
                roster.replace("\n", "\r\n"),
                roster + "extra\n"
        }) {
            byte[] data = invalid.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            ConfigEnvelopeRecord bad = new ConfigEnvelopeRecord(v, i, e, data, sign(trusted, v, i, e, data));
            reject(() -> SignedReserveRoster.verify(key, v, n, "lab", bad));
        }
        byte[] profile = {97, 98, 99}; // synthetic bytes, not a VPN credential
        String profileDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        byte[] boundRoster = ("JOKER-RESERVE-V1\nscope=lab\nnode=a:" + profileDigest +
                "\nnode=b:" + digest + "\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        SignedReserveRoster bound = SignedReserveRoster.verify(key, v, n, "lab",
                new ConfigEnvelopeRecord(v, i, e, boundRoster, sign(trusted, v, i, e, boundRoster)));
        byte[] authenticated = bound.verifyProfile("a", profile, v, n, "lab");
        check(Arrays.equals(authenticated, profile) && authenticated != profile);
        profile[0] = 100;
        check(authenticated[0] == 97);
        reject(() -> bound.verifyProfile("a", profile, v, n, "lab"));
        reject(() -> bound.verifyProfile("b", authenticated, v, n, "lab"));
        reject(() -> bound.verifyProfile("unknown", authenticated, v, n, "lab"));
        reject(() -> bound.verifyProfile(null, authenticated, v, n, "lab"));
        reject(() -> bound.verifyProfile("a", authenticated, v + 1, n, "lab"));
        reject(() -> bound.verifyProfile("a", authenticated, v, e, "lab"));
        reject(() -> bound.verifyProfile("a", authenticated, v, i - 1, "lab"));
        reject(() -> bound.verifyProfile("a", authenticated, v, n, "other"));
        reject(() -> bound.verifyProfile("a", null, v, n, "lab"));
        reject(() -> bound.verifyProfile("a", new byte[0], v, n, "lab"));
        reject(() -> bound.verifyProfile("a", new byte[262145], v, n, "lab"));
        check(Arrays.equals(authenticated, bound.verifyProfile("a", authenticated, v, e - 1, "lab")));
        System.out.println("SignedConfigVerifier: " + checks + " checks passed");
    }
}

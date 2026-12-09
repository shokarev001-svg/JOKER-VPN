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
        System.out.println("SignedConfigVerifier: " + checks + " checks passed");
    }
}

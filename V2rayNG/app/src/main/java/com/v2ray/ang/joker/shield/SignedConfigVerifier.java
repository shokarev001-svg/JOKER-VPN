package com.v2ray.ang.joker.shield;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;

/** Standalone verifier. Caller must supply a pinned key, trusted time and durable version floor. */
public final class SignedConfigVerifier {
    private static final int MAX_PAYLOAD = 256 * 1024;
    private static final long MAX_LIFETIME = 7 * 86400L;
    private SignedConfigVerifier() {}

    public static byte[] verify(RSAPublicKey pinnedKey, long versionFloor, long now,
                                long version, long issued, long expires, byte[] payload,
                                byte[] signature) throws GeneralSecurityException, IOException {
        if (pinnedKey == null || pinnedKey.getModulus().bitLength() < 3072
                || versionFloor < 0 || version <= versionFloor || now < 0
                || issued < 0 || issued > now || expires <= now || expires <= issued
                || expires - issued > MAX_LIFETIME || payload == null
                || payload.length == 0 || payload.length > MAX_PAYLOAD || signature == null
                || signature.length != (pinnedKey.getModulus().bitLength() + 7) / 8) {
            throw new GeneralSecurityException("Invalid configuration envelope");
        }
        byte[] snapshot = payload.clone();
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pinnedKey);
        verifier.update(signingBytes(version, issued, expires, snapshot));
        if (!verifier.verify(signature.clone())) {
            throw new GeneralSecurityException("Invalid configuration signature");
        }
        return snapshot;
    }

    /**
     * Reauthenticate a previously committed envelope after process restart.
     * committedVersion must come from the trusted durable version record, not
     * from the envelope being checked. No older or uncommitted version is usable.
     * The caller must persist the envelope and version atomically and protect
     * the version record from rollback. This method does not provide storage.
     */
    public static byte[] verifyCommitted(RSAPublicKey pinnedKey, long committedVersion,
                                         long now, long version, long issued, long expires,
                                         byte[] payload, byte[] signature)
            throws GeneralSecurityException, IOException {
        if (committedVersion <= 0 || version != committedVersion) {
            throw new GeneralSecurityException("Configuration version not committed");
        }
        return verify(pinnedKey, committedVersion - 1, now, version, issued, expires,
                payload, signature);
    }

    static byte[] signingBytes(long version, long issued, long expires, byte[] payload)
            throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write("JOKER-VPN-CONFIG-V1\u0000".getBytes(StandardCharsets.US_ASCII));
            out.writeLong(version);
            out.writeLong(issued);
            out.writeLong(expires);
            out.writeInt(payload.length);
            out.write(payload);
        }
        return buffer.toByteArray();
    }
}

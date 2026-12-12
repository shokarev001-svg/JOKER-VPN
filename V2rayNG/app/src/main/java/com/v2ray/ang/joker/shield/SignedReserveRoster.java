package com.v2ray.ang.joker.shield;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Experimental signed reserve roster. No endpoints, keys or profile installation.
 * The caller supplies an independent committed version, pinned public key,
 * trusted time and expected subscription scope. Digests must be matched to
 * exact authenticated profile bytes before any future runtime use.
 */
public final class SignedReserveRoster {
    public final long version, issued, expires;
    private final Map<String, String> nodes;
    private final String scope;

    private SignedReserveRoster(long version, long issued, long expires, String scope, Map<String, String> nodes) {
        this.version = version;
        this.issued = issued;
        this.scope = scope;
        this.expires = expires;
        this.nodes = Collections.unmodifiableMap(new LinkedHashMap<>(nodes));
    }

    public Map<String, String> nodes() { return nodes; }

    /**
     * Return a defensive copy of the exact profile bytes covered by the signed
     * digest. No parsing, endpoint authentication, installation or routing.
     * Caller must recheck independent version, time and scope at use.
     */
    public byte[] verifyProfile(String node, byte[] profile, long committedVersion,
            long now, String expectedScope) throws GeneralSecurityException {
        if (committedVersion != version || now < issued || now >= expires ||
                !scope.equals(expectedScope) || node == null ||
                profile == null || profile.length == 0 || profile.length > 262144)
            throw new GeneralSecurityException("Invalid profile context");
        String expected = nodes.get(node);
        if (expected == null) throw new GeneralSecurityException("Unknown node");
        byte[] snapshot = profile.clone();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(snapshot);
        byte[] expectedBytes = new byte[32];
        for (int i = 0; i < expectedBytes.length; i++) {
            expectedBytes[i] = (byte) Integer.parseInt(expected.substring(2*i, 2*i+2), 16);
        }
        if (!MessageDigest.isEqual(digest, expectedBytes))
            throw new GeneralSecurityException("Profile integrity mismatch");
        return snapshot;
    }


    public static SignedReserveRoster verify(RSAPublicKey key, long committedVersion,
            long now, String expectedScope, ConfigEnvelopeRecord record)
            throws GeneralSecurityException, IOException {
        if (record == null || expectedScope == null ||
                !expectedScope.matches("[A-Za-z0-9_-]{1,64}"))
            throw new GeneralSecurityException("Invalid roster scope");
        byte[] bytes = SignedConfigVerifier.verifyCommitted(key, committedVersion, now,
                record.version, record.issued, record.expires, record.payload(), record.signature());
        if (bytes.length > 4096) throw new GeneralSecurityException("Roster too large");
        for (byte b : bytes) {
            if (b != 10 && (b < 32 || b > 126))
                throw new GeneralSecurityException("Invalid roster encoding");
        }
        String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\\n", -1);
        if (lines.length < 5 || lines.length > 35 ||
                !lines[0].equals("JOKER-RESERVE-V1") ||
                !lines[1].equals("scope=" + expectedScope) ||
                !lines[lines.length - 1].isEmpty())
            throw new GeneralSecurityException("Invalid roster format");
        Map<String, String> nodes = new LinkedHashMap<>();
        for (int i = 2; i < lines.length - 1; i++) {
            if (!lines[i].matches("node=[A-Za-z0-9_-]{1,48}:[0-9a-f]{64}"))
                throw new GeneralSecurityException("Invalid roster entry");
            String[] pair = lines[i].substring(5).split(":", -1);
            if (nodes.put(pair[0], pair[1]) != null)
                throw new GeneralSecurityException("Duplicate node");
        }
        return new SignedReserveRoster(record.version, record.issued, record.expires, expectedScope, nodes);
    }
}

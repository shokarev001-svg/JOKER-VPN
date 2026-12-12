package com.v2ray.ang.joker.shield;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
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
    public final long version, expires;
    private final Map<String, String> nodes;

    private SignedReserveRoster(long version, long expires, Map<String, String> nodes) {
        this.version = version;
        this.expires = expires;
        this.nodes = Collections.unmodifiableMap(new LinkedHashMap<>(nodes));
    }

    public Map<String, String> nodes() { return nodes; }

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
        return new SignedReserveRoster(record.version, record.expires, nodes);
    }
}

package com.v2ray.ang.joker.shield;

import java.io.*;

/** Bounded, immutable record framing; cryptographic verification is separate. */
public final class ConfigEnvelopeRecord {
    private static final int MAGIC = 0x4a534331;
    public static final int MAX_BYTES = 4 + 24 + 8 + 262144 + 1024;
    public final long version, issued, expires;
    private final byte[] payload, signature;

    public ConfigEnvelopeRecord(long version, long issued, long expires, byte[] payload, byte[] signature) {
        if (version <= 0 || issued < 0 || expires <= issued ||
                payload == null || payload.length == 0 || payload.length > 262144 ||
                signature == null || signature.length == 0 || signature.length > 1024) {
            throw new IllegalArgumentException("Invalid envelope record");
        }
        this.version = version;
        this.issued = issued;
        this.expires = expires;
        this.payload = payload.clone();
        this.signature = signature.clone();
    }

    public byte[] payload() { return payload.clone(); }
    public byte[] signature() { return signature.clone(); }

    public byte[] encode() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeInt(MAGIC);
            out.writeLong(version);
            out.writeLong(issued);
            out.writeLong(expires);
            out.writeInt(payload.length);
            out.write(payload);
            out.writeInt(signature.length);
            out.write(signature);
        }
        return bytes.toByteArray();
    }

    public static ConfigEnvelopeRecord decode(byte[] encoded) throws IOException {
        if (encoded == null || encoded.length > MAX_BYTES) throw new IOException("Invalid record size");
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(encoded))) {
            if (in.readInt() != MAGIC) throw new IOException("Invalid record format");
            long version = in.readLong(), issued = in.readLong(), expires = in.readLong();
            byte[] payload = readField(in, 262144);
            byte[] signature = readField(in, 1024);
            if (in.read() != -1) throw new IOException("Trailing record bytes");
            try {
                return new ConfigEnvelopeRecord(version, issued, expires, payload, signature);
            } catch (IllegalArgumentException ex) {
                throw new IOException("Invalid record metadata", ex);
            }
        }
    }

    private static byte[] readField(DataInputStream in, int max) throws IOException {
        int length = in.readInt();
        if (length <= 0 || length > max || length > in.available())
            throw new IOException("Invalid record field size");
        byte[] field = new byte[length];
        in.readFully(field);
        return field;
    }
}

package com.v2ray.ang.joker.shield;

import java.io.IOException;
import java.util.Arrays;

public final class ConfigEnvelopeRecordCheck {
    private static int checks;
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("Record check failed");
        checks++;
    }
    private static void reject(byte[] data) throws Exception {
        try { ConfigEnvelopeRecord.decode(data); }
        catch (IOException expected) { checks++; return; }
        throw new AssertionError("Invalid record accepted");
    }
    public static void main(String[] args) throws Exception {
        byte[] p = {1,2,3}, s = {4,5};
        ConfigEnvelopeRecord rec = new ConfigEnvelopeRecord(2, 10, 20, p, s);
        p[0] = 9; s[0] = 9;
        byte[] encoded = rec.encode();
        ConfigEnvelopeRecord read = ConfigEnvelopeRecord.decode(encoded);
        check(read.version == 2 && read.issued == 10 && read.expires == 20);
        check(Arrays.equals(read.payload(), new byte[]{1,2,3}));
        check(Arrays.equals(read.signature(), new byte[]{4,5}));
        read.payload()[0] = 0;
        check(read.payload()[0] == 1);
        for (int n = 0; n < encoded.length; n++) reject(Arrays.copyOf(encoded, n));
        reject(Arrays.copyOf(encoded, encoded.length + 1));
        byte[] bad = encoded.clone(); bad[0] ^= 1; reject(bad);
        bad = encoded.clone(); bad[28] = 127; reject(bad);
        reject(new byte[ConfigEnvelopeRecord.MAX_BYTES + 1]);
        ConfigEnvelopeRecord max = new ConfigEnvelopeRecord(3, 10, 20, new byte[262144], new byte[1024]);
        check(max.encode().length == ConfigEnvelopeRecord.MAX_BYTES);
        check(ConfigEnvelopeRecord.decode(max.encode()).payload().length == 262144);
        System.out.println("ConfigEnvelopeRecord: " + checks + " checks passed");
    }
}

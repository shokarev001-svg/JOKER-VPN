package com.v2ray.ang.handler

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

class PhoenixRescueTest {
    // Cross-language known answer from test_phoenix_rescue.fixture with a disposable signer.
    // Only public data is retained. This key has no release or membership authority.
    private val publicBytes = Base64.getDecoder().decode(
        "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA7b9VP5n2omo3V3SRdjf/Sq8MafuxLfhl7bLEsUtRwNX7kRpX2bHO" +
        "utVNhpPdjWks3JRa/wMtZ7U8pju9K9j7WxMxA3zzgjIRylakpOjLSLqwK8SfQ3DioZpK+OaCPAhbqVO0hPJ4lJ5CkJO1GxJD" +
        "am8ls4jGEr+68DxvOgKNB05hqvcY6hVS1Q2/0PDE2ntyOMWNwr61/o4upbP7ik4eDDj73nHEXs0G4vqL+clIdPrLog/QfdyL" +
        "GkvtnThbldrLWg7w9ZVoz8xtZA2ufTULQQfMmynTE0MkYSZCfpfJuh5ueHoUmkfLatBiXO93tzXnfY7lG+HfR2kKMsaKwUCJ" +
        "smj+E1XNwdx76cB2AdldUa4urID2vJNxCgsJQjKp3Ut19Q68smo6QLL3bSPpDnU6Xs7ItlVZlE8L1O+z/egV8oTd5NbsQ44B" +
        "66ww02QaLvgSWhWFr5i3IBuXOMynTSzI1rIT/f/XMRD4SknJb8i7ZrrDYs6h0UR0oE9wPAeGu5kjAgMBAAE="
    )
    private val file = Base64.getDecoder().decode(
        "SlBSMQAAAnhKU0MxAAAAAAAAAAcAAAAAAAAAZAAAAAAAAAEsAAAA1EpPS0VSLVJFU0VSVkUtVjEKc2NvcGU9YWFhYWFhYWFh" +
        "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEKbm9kZT1wcmltYXJ5OjU4OGJhYzY5ZTliY2IzZTE4NmI3YzgyMWRiM2FhNWE5Mjg3" +
        "OWEzMTRlMTc4OWE2OTk4OTE4MGZiM2Q3MWRiZTgKbm9kZT1zdGFuZGJ5OmFlMmRmODg3YTAxMjBhNTkwNzM2ZTYyYjEwYTQ3" +
        "N2QxZmRiZjdkYmIyM2FiY2MwNzk4YWM1Njk1YmIxMjcxN2QKAAABgOSbf59S2IV7uz7r8e5Y0gcO/zr/fJITW5Rexpzv1lK0" +
        "Xgi/KBf/plEsru4FbmJQKc9M3ykY4mNOsIarczZR/iZIBNR2Z4ci80o9z/dj6aiWzN1Vfaa+icrt6DIDfKb5cLETZ4AWd5BB" +
        "rHjEvAF/qQos3wVcl7VuQtfYUJhptrl3iLdG32ciKdrDX3bCk17gpZCmarKWVPpFwx9nqHs/KUcMGWZy8S4eVWIuckrDR80A" +
        "Dv0RdPtxoDhL6hvhlzAJJS1G3bcjalQQeE7aZvWTcFfgBlmNj1XQvb+Yn9re9WtOgqZz6Xzkg5akRkZz01jwIDmOj/ZExUvl" +
        "vHnJ3MLNfwOB3aGVgqj3Td4yXHTp4N62I83PsiLy6jLwuUmu0xlVjHllKbiRBMkSlYS0KzGq2v4RPj7fKiOm38MU7qKWD4xx" +
        "GsuBxqfdK97DGFgfKdAS5zrt0jj71nTN+Nj8SBn93UqHlVh5dVTDmXzcnCehNx5I4nc7qD9MIjVkb+R4nzImhgAAANh7ImZs" +
        "b3ciOiJ4dGxzLXJwcngtdmlzaW9uIiwiaG9zdCI6IjguOC44LjgiLCJuZXR3b3JrIjoidGNwIiwicG9ydCI6NDQzLCJwdWJs" +
        "aWNfa2V5IjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsInNjaGVtYSI6MSwic2VjdXJp" +
        "dHkiOiJyZWFsaXR5Iiwic2hvcnRfaWQiOiIwMTIzNDU2Nzg5YWJjZGVmIiwic25pIjoid3d3LmV4YW1wbGUuY29tIn0AAADU" +
        "eyJmbG93IjoieHRscy1ycHJ4LXZpc2lvbiIsImhvc3QiOiIxLjEuMS4xIiwibmV0d29yayI6InRjcCIsInBvcnQiOjQ0Mywi" +
        "cHVibGljX2tleSI6IkFRSURCQVVHQndnSkNnc01EUTRQRUJFU0V4UVZGaGNZR1JvYkhCMGVIeUEiLCJzY2hlbWEiOjEsInNl" +
        "Y3VyaXR5IjoicmVhbGl0eSIsInNob3J0X2lkIjoiMDEyMzQ1Njc4OWFiY2RlZiIsInNuaSI6InR3by5leGFtcGxlIn0="
    )
    private val signer = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(publicBytes)) as RSAPublicKey
    private val pin = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
    private fun trust(floor: Long = 6, scope: String = "a".repeat(32), standby: String = pin,
                      now: Long = 110, expires: Long = 200) =
        PhoenixRescue.Trust(signer, floor, scope, standby, now, expires, "38394759-4033-4abc-8fc0-148c67c839a0")

    @Test fun pythonRescuePreviewCannotExtendMembership() {
        val preview = checkNotNull(PhoenixRescue.preview(file, trust()))
        assertEquals(7L, preview.version)
        assertEquals(200L, preview.expires)
        assertEquals("8.8.8.8", preview.primary)
        assertEquals("1.1.1.1", preview.standby)
        assertEquals(300L, PhoenixRescue.preview(file, trust(expires = 400))?.expires)
    }

    @Test fun refuseReplayWrongScopePinAndExpiry() {
        for (context in listOf(trust(floor = 7), trust(floor = 8), trust(scope = "b".repeat(32)),
            trust(standby = ""), trust(now = 99), trust(now = 300, expires = 400), trust(expires = 110))) {
            assertNull(PhoenixRescue.preview(file, context))
        }
    }

    @Test fun rejectCorruptionAcrossFramingSignatureAndBothProfiles() {
        for (pos in listOf(0, 7, 15, 55, 280, 500, 690, file.lastIndex - 10)) {
            val changed = file.copyOf()
            changed[pos] = (changed[pos].toInt() xor 1).toByte()
            assertNull(PhoenixRescue.preview(changed, trust()))
        }
        for (other in listOf(ByteArray(0), ByteArray(4097), file.copyOf(file.size - 1), file + 0.toByte())) {
            assertNull(PhoenixRescue.preview(other, trust()))
        }
    }
}

package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.tencent.mmkv.MMKV
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class MembershipTokenPersistenceTest {
    private val key = "JOKER_MEMBERSHIP_TOKEN_V1"

    @Test fun existingMembershipSurvivesStoreReopen() {
        val id = "membership-test-" + UUID.randomUUID()
        val fixture = "ab".repeat(32)
        try {
            MMKV.mmkvWithID(id, MMKV.MULTI_PROCESS_MODE).let { store ->
                try {
                    assertTrue(store.encode(key, fixture))
                    store.sync()
                    assertTrue(MmkvManager.getOrCreateMembershipToken(store) == fixture)
                } finally { store.close() }
            }
            MMKV.mmkvWithID(id, MMKV.MULTI_PROCESS_MODE).let { store ->
                try {
                    assertTrue(MmkvManager.getOrCreateMembershipToken(store) == fixture)
                } finally { store.close() }
            }
        } finally { MMKV.removeStorage(id) }
    }

    @Test fun newCredentialIsReusedAndCorruptCredentialIsNotOverwritten() {
        val id = "membership-test-" + UUID.randomUUID()
        val store = MMKV.mmkvWithID(id, MMKV.MULTI_PROCESS_MODE)
        try {
            val token = MmkvManager.getOrCreateMembershipToken(store)
            assertTrue(Regex("[0-9a-f]{64}").matches(token))
            assertTrue(token == MmkvManager.getOrCreateMembershipToken(store))
            assertTrue(store.encode(key, "invalid-fixture"))
            try {
                MmkvManager.getOrCreateMembershipToken(store)
                fail("Invalid stored credential accepted")
            } catch (_: IllegalStateException) {
                assertTrue(store.decodeString(key) == "invalid-fixture")
            }
        } finally {
            store.close()
            MMKV.removeStorage(id)
        }
    }
}

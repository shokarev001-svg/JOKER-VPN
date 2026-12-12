package com.v2ray.ang.ui.main

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.v2ray.ang.R
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Fresh offline emulator only; no profile import or VPN permission grant. */
@RunWith(AndroidJUnit4::class)
class ShieldFreshInstallTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun emptyProfileDisablesConnectionAndCheck() {
        val empty = compose.activity.getString(R.string.title_file_chooser)
        val connect = compose.activity.getString(R.string.joker_connect)
        val check = compose.activity.getString(R.string.connection_test_pending)
        compose.waitUntil(15_000) {
            compose.onAllNodesWithText(empty).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onAllNodes(hasText(empty))[0].assertIsDisplayed()
        compose.onNodeWithText(connect).performScrollTo().assertIsDisplayed().assertIsNotEnabled()
        compose.onNodeWithText(check).performScrollTo().assertIsDisplayed().assertIsNotEnabled()
    }
}

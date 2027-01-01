package io.github.mrlundaa.lanscan.demo

import android.content.Context
import android.content.Intent
import io.github.mrlundaa.lanscan.engine.ScanDataSource

/**
 * Debug-only switch for the fictional store-screenshot network.
 * Enable:  adb shell am start -n io.github.mrlundaa.lanscan.debug/io.github.mrlundaa.lanscan.MainActivity --ez lanscan_demo true
 * Disable: the same command with `--ez lanscan_demo false`.
 */
internal object DemoHooks {
    private const val PREFS = "lanscan_demo"
    private const val KEY_ENABLED = "enabled"
    const val EXTRA_DEMO = "lanscan_demo"

    fun handleLaunchIntent(context: Context, intent: Intent?) {
        if (intent?.hasExtra(EXTRA_DEMO) != true) return
        val enabled = intent.getBooleanExtra(EXTRA_DEMO, false)
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, enabled)
            .putInt(DemoNetwork.KEY_SCAN_COUNT, 0)
            .commit()
    }

    fun dataSource(context: Context): ScanDataSource? =
        if (prefs(context).getBoolean(KEY_ENABLED, false)) DemoNetwork(prefs(context)) else null

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

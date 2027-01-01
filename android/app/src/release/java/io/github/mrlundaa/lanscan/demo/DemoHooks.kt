package io.github.mrlundaa.lanscan.demo

import android.content.Context
import android.content.Intent
import io.github.mrlundaa.lanscan.engine.ScanDataSource

/** Release builds never contain demo data: the hooks are no-ops. */
internal object DemoHooks {
    fun handleLaunchIntent(context: Context, intent: Intent?) = Unit

    fun dataSource(context: Context): ScanDataSource? = null
}

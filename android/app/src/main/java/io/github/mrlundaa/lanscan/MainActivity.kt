package io.github.mrlundaa.lanscan

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.view.WindowCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.mrlundaa.lanscan.demo.DemoHooks
import io.github.mrlundaa.lanscan.ui.LanScanApp
import io.github.mrlundaa.lanscan.ui.MainViewModel
import io.github.mrlundaa.lanscan.ui.theme.LanScanTheme
import io.github.mrlundaa.lanscan.model.ThemeMode

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) DemoHooks.handleLaunchIntent(this, intent)
        enableEdgeToEdge()
        setContent {
            val vm: MainViewModel = viewModel()
            val state by vm.state.collectAsState()
            val systemDark = isSystemInDarkTheme()
            val dark = when (state.themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> systemDark
            }
            SideEffect {
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !dark
                    isAppearanceLightNavigationBars = !dark
                }
            }
            LanScanTheme(
                themeMode = state.themeMode,
                palettePreset = state.palettePreset
            ) {
                LanScanApp(vm = vm)
            }
        }
    }
}

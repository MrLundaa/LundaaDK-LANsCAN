package io.github.mrlundaa.lanscan

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.mrlundaa.lanscan.ui.LanScanApp
import io.github.mrlundaa.lanscan.ui.MainViewModel
import io.github.mrlundaa.lanscan.ui.theme.LanScanTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val vm: MainViewModel = viewModel()
            val state by vm.state.collectAsState()
            LanScanTheme(
                themeMode = state.themeMode,
                palettePreset = state.palettePreset
            ) {
                LanScanApp(vm = vm)
            }
        }
    }
}

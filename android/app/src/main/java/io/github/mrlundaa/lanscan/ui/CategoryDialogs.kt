package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.ui.theme.CUSTOM_CATEGORY_SWATCHES
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.contrastOn
import io.github.mrlundaa.lanscan.ui.theme.parseHexColor

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun CreateCustomCategoryDialog(
    onDismiss: () -> Unit,
    onCreate: (String, String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var selectedHex by remember { mutableStateOf(CUSTOM_CATEGORY_SWATCHES.first()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("New Custom Category", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Category Name") },
                    placeholder = { Text("e.g. Lab Gear, Studio Audio...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("Color", style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val colorNames = listOf("Blue", "Sky blue", "Teal", "Green", "Lime", "Yellow", "Orange", "Red", "Pink", "Purple", "Indigo", "Gray")
                    CUSTOM_CATEGORY_SWATCHES.forEachIndexed { index, hex ->
                        val col = parseHexColor(hex)
                        val isSel = hex == selectedHex
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .semantics { contentDescription = "${colorNames.getOrElse(index) { "Color" }}, $hex" }
                                .selectable(selected = isSel, role = Role.RadioButton) { selectedHex = hex },
                            contentAlignment = Alignment.Center
                        ) {
                            Box(Modifier.size(30.dp).clip(CircleShape).background(col), contentAlignment = Alignment.Center) {
                                if (isSel) {
                                    Icon(Icons.Default.Check, null, tint = contrastOn(col), modifier = Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }
                if (name.isNotBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Preview:", style = MaterialTheme.typography.labelSmall)
                        CategoryPill(label = name.trim(), color = parseHexColor(selectedHex))
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = name.isNotBlank(),
                onClick = { onCreate(name.trim(), selectedHex) }
            ) {
                Text("Create")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
internal fun CategoryPickerDialog(
    host: HostRecord,
    state: MainUiState,
    onDismiss: () -> Unit,
    onSelect: (String) -> Unit,
    onCreateCustomAndAssign: (String, String) -> Unit
) {
    val palette = LocalLanScanPalette.current
    var showCreate by remember { mutableStateOf(false) }

    if (showCreate) {
        CreateCustomCategoryDialog(
            onDismiss = { showCreate = false },
            onCreate = onCreateCustomAndAssign
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Set Category — ${host.displayName()}", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
        text = {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Surface(
                    modifier = Modifier.fillMaxWidth().clickable { onSelect("") },
                    color = if (host.categoryOverride.isBlank()) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Auto-detect (${host.category.label})", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        if (host.categoryOverride.isBlank()) Icon(Icons.Default.Check, null, modifier = Modifier.size(18.dp))
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 2.dp))
                state.allCategoryKeys().forEach { (key, label) ->
                    val col = palette.categoryColorForKey(key, state.customCategories)
                    val isSelected = host.categoryOverride == key
                    Surface(
                        modifier = Modifier.fillMaxWidth().clickable { onSelect(key) },
                        color = if (isSelected) col.copy(alpha = 0.22f) else Color.Transparent,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(
                            Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Box(Modifier.size(10.dp).clip(CircleShape).background(col))
                            Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f), fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal)
                            if (isSelected) Icon(Icons.Default.Check, null, modifier = Modifier.size(18.dp), tint = col)
                        }
                    }
                }
            }
        },
        confirmButton = {
            OutlinedButton(onClick = { showCreate = true }) {
                Icon(Icons.Default.Add, null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("New Custom")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

package dev.nercone.replayintegrity.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircleOutline
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.RemoveCircleOutline
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import dev.nercone.replayintegrity.R
import dev.nercone.replayintegrity.engine.EngineSettings
import dev.nercone.replayintegrity.engine.Target
import dev.nercone.replayintegrity.engine.TargetMode
import dev.nercone.replayintegrity.engine.TargetScope
import dev.nercone.replayintegrity.ui.Notices.notices

/** The applications whose keys TEESimulator-RS attests, and the rules that shape the list. */
object TargetsScreen {
    /** The Play stack, which is always a target (`TargetList::ALWAYS` of the engine). */
    val ALWAYS = setOf("com.google.android.gms", "com.google.android.gsf", "com.android.vending")

    @Composable
    fun Content(data: ScreenData, model: AppViewModel) {
        val state = data.state
        val preferences = data.preferences
        LaunchedEffect(Unit) { model.loadApps() }
        var query by rememberSaveable { mutableStateOf("") }
        val targets = state.status?.targets?.targets.orEmpty()
        val shown = targets.filter { target ->
            query.isBlank() || target.packageName.contains(query, ignoreCase = true) || state.apps?.get(target.packageName)?.label?.contains(query, ignoreCase = true) == true
        }
        // The targets form one segmented group, so the list keeps the gap of such a group and
        // the items above it add the rest of the usual spacing.
        val gap = ListItemDefaults.SegmentedGap
        val extra = Widgets.SPACING - gap
        Widgets.Screen(spacing = gap) {
            notices(data, model, extra)
            item(key = "rules") { Box(Modifier.padding(bottom = extra)) { Rules(preferences.settings, data.editable, model) } }
            item(key = "header") {
                Column(Modifier.padding(bottom = extra), verticalArrangement = Arrangement.spacedBy(Widgets.SPACING)) {
                    Widgets.Header(pluralStringResource(R.plurals.targets_current, targets.size, targets.size))
                    if (state.status?.targets == null) {
                        Widgets.Help(stringResource(R.string.targets_none))
                    } else {
                        OutlinedTextField(
                            query,
                            { query = it },
                            label = { Text(stringResource(R.string.search)) },
                            leadingIcon = { Icon(Icons.Default.Search, null) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
            itemsIndexed(shown, key = { _, target -> target.packageName }) { index, target -> TargetItem(index, shown.size, target, state.apps, preferences.licensedPackages, data.editable, model) }
        }
    }

    /** The rules that decide the list: which applications, how their keys are handled, and the packages added or left out. */
    @Composable
    fun Rules(settings: EngineSettings, editable: Boolean, model: AppViewModel) {
        Widgets.Section(stringResource(R.string.targets_rules)) {
            Widgets.ChoiceItem(
                0, 5,
                headline = stringResource(R.string.targets_scope),
                options = TargetScope.entries,
                selected = settings.targetScope,
                describe = { Labels.targetScope(it) },
                onSelect = { scope -> model.configureEngine { it.copy(targetScope = scope) } },
                enabled = editable,
                icon = Icons.Default.Apps,
                description = stringResource(R.string.targets_scope_help),
            )
            Widgets.ChoiceItem(
                1, 5,
                headline = stringResource(R.string.targets_mode),
                options = TargetMode.entries,
                selected = settings.targetMode,
                describe = { Labels.targetMode(it) },
                onSelect = { mode -> model.configureEngine { it.copy(targetMode = mode) } },
                enabled = editable,
                icon = Icons.Default.Key,
                description = stringResource(R.string.targets_mode_help),
            )
            Widgets.ChoiceItem(
                2, 5,
                headline = stringResource(R.string.targets_play_mode),
                options = TargetMode.entries,
                selected = settings.playTargetMode,
                describe = { Labels.targetMode(it) },
                onSelect = { mode -> model.configureEngine { it.copy(playTargetMode = mode) } },
                enabled = editable,
                icon = Icons.Default.Shop,
                description = stringResource(R.string.targets_play_mode_help),
            )
            Widgets.StringListItem(
                3, 5,
                headline = stringResource(R.string.targets_extra),
                items = settings.extraPackages,
                label = stringResource(R.string.settings_package),
                help = stringResource(R.string.targets_extra_help),
                validate = { EngineSettings.isPackageName(it) },
                onAdd = { name -> model.configureEngine { it.copy(extraPackages = (it.extraPackages + name).distinct()) } },
                onRemove = { name -> model.configureEngine { it.copy(extraPackages = it.extraPackages - name) } },
                icon = Icons.Default.AddCircleOutline,
                enabled = editable,
            )
            Widgets.StringListItem(
                4, 5,
                headline = stringResource(R.string.targets_excluded),
                items = settings.excludedPackages,
                label = stringResource(R.string.settings_package),
                help = stringResource(R.string.targets_excluded_help),
                validate = { EngineSettings.isPackageName(it) && it !in ALWAYS },
                onAdd = { name -> model.configureEngine { it.copy(excludedPackages = (it.excludedPackages + name).distinct()) } },
                onRemove = { name -> model.configureEngine { it.copy(excludedPackages = it.excludedPackages - name) } },
                icon = Icons.Default.RemoveCircleOutline,
                enabled = editable,
            )
        }
    }

    /**
     * One target. An application that Google Play did not install says so (`Licensing`), and
     * opens a dialog that explains the licensing gate and lets the user confirm its license, or
     * take the confirmation back.
     */
    @Composable
    fun TargetItem(index: Int, count: Int, target: Target, apps: Map<String, InstalledApp>?, licensed: List<String>, editable: Boolean, model: AppViewModel) {
        val app = apps?.get(target.packageName)
        val always = target.packageName in ALWAYS
        val unlicensed = app != null && Licensing.mayBeUnlicensed(app, licensed)
        val confirmed = app != null && target.packageName in licensed && Licensing.mayBeUnlicensed(app, emptyList())
        var asking by rememberSaveable { mutableStateOf(false) }
        Widgets.Item(
            index, count,
            headline = app?.label ?: target.packageName,
            supporting = listOfNotNull(
                target.packageName.takeIf { app != null },
                Labels.targetMode(target.mode),
                stringResource(R.string.target_system).takeIf { app?.system == true },
                stringResource(R.string.target_not_installed).takeIf { apps != null && app == null },
                installer(app).takeIf { unlicensed },
                stringResource(R.string.licensing_confirmed).takeIf { confirmed },
            ).joinToString(" · "),
            icon = when {
                always -> Icons.Default.Lock
                unlicensed -> Icons.Default.Warning
                else -> Icons.Default.Android
            },
            trailing = if (always) {
                null
            } else {
                { IconButton(enabled = editable, onClick = { model.exclude(target.packageName, true) }) { Icon(Icons.Default.Block, stringResource(R.string.target_exclude)) } }
            },
            onClick = if (unlicensed || confirmed) ({ asking = true }) else null,
        )
        if (asking && app != null) {
            AlertDialog(
                onDismissRequest = { asking = false },
                title = { Text(stringResource(R.string.licensing_dialog_title, app.label)) },
                text = { Text(stringResource(R.string.licensing_dialog_text)) },
                confirmButton = {
                    TextButton(onClick = { model.setLicensed(app.packageName, !confirmed); asking = false }) {
                        Text(stringResource(if (confirmed) R.string.licensing_unmark else R.string.licensing_mark))
                    }
                },
                dismissButton = { TextButton(onClick = { asking = false }) { Text(stringResource(R.string.cancel)) } },
            )
        }
    }

    /** Which application installed `app`, when Google Play did not. */
    @Composable
    fun installer(app: InstalledApp?): String =
        app?.installer?.let { stringResource(R.string.licensing_other_installer, it) } ?: stringResource(R.string.licensing_unknown_installer)
}

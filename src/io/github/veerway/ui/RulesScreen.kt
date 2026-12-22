package io.github.veerway.ui

import io.github.veerway.R
import io.github.veerway.core.Rules
import io.github.veerway.presentation.MainViewModel
import io.github.veerway.presentation.UiState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringArrayResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

/** One entry of the Rules-tab lazy list - either a collapsible section
 *  header ("My rules" / "Built-in") or a rule row. The sealed shape keeps the LazyColumn
 *  single-keyed and the headers first-class items (sticky-free, but cheap). */
private sealed interface RulesItem {
    data class Header(val id: String, val title: String, val count: Int) : RulesItem
    data class Row(val rule: Rules.Rule, val uid: Int) : RulesItem
}

/** Index of a route in Rules.ALL_ROUTES (the old
 *  hand-rolled for-loop in MainActivity was `indexOf` with a 0-fallback; Array.indexOf
 *  compares by equals - identical first-match semantics). */
private fun routeIndexOf(r: Rules.Route): Int = Rules.ALL_ROUTES.indexOf(r).coerceAtLeast(0)

/** The redesigned Rules tab, extracted from MainActivity.
 *
 *  Layout: the lazy list takes almost the whole tab - add is a FAB, import/reset live
 *  behind the overflow menu, and only the search field + route-filter chips sit above
 *  the list. Sections split user rules (added manually or imported) from the builtin
 *  table; both are collapsible. Route is shown per row as a tappable chip that opens
 *  the route picker; deleting shows an undo snackbar; adding runs through a dialog with
 *  format hint and duplicate validation; switchy import is a paste dialog or a SAF file
 *  picker (the raw 3-line JSON field is gone); reset asks for confirmation and can drop
 *  only the user rules. The rule semantics (direct/tor/tpws, last match wins) are
 *  untouched - the display order never rewrites the stored table order.
 *
 *  [onImportFile] launches the SAF picker owned by the Activity (registerForActivityResult
 *  must run before STARTED, so the launcher cannot live in a composable).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RulesScreen(vm: MainViewModel, ui: UiState, onImportFile: () -> Unit) {
    val snackbarHost = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val undoLabel = stringResource(R.string.rule_undo)
    val routeLabels = stringArrayResource(R.array.route_labels)

    // read the version: a bump is what recomposes this tab after add/remove/import/reset
    ui.rulesVersion

    var addOpen by remember { mutableStateOf(false) }
    var importOpen by remember { mutableStateOf(false) }
    var resetOpen by remember { mutableStateOf(false) }
    var moreOpen by remember { mutableStateOf(false) }
    var routePick by remember { mutableStateOf<Rules.Rule?>(null) }
    val collapsed = remember { mutableStateOf(setOf<String>()) }

    // ---- search (substring, case-insensitive) + route filter chips (-1 = all) ----
    val query = ui.rulesQuery.trim()
    val all = vm.rulesList()
    val filtered = all.filter { rule ->
        (ui.routeFilter < 0 || routeIndexOf(rule.route) == ui.routeFilter) &&
                (query.isEmpty() || rule.pattern.contains(query, ignoreCase = true))
    }

    // Display-only order: user rules first, then builtin; inside a section by route, then
    // pattern. The stored table keeps its routing order (last match wins) - sorting here
    // never rewrites it.
    fun displayOrder(rules: List<Rules.Rule>): List<Rules.Rule> =
        rules.sortedWith(compareBy({ routeIndexOf(it.route) }, { it.pattern }))
    val users = displayOrder(filtered.filter { vm.isUserRule(it) })
    val builtins = displayOrder(filtered.filter { !vm.isUserRule(it) })
    val userTitle = stringResource(R.string.rules_section_user)
    val builtinTitle = stringResource(R.string.rules_section_builtin)
    // uid = position in the stored table: stable per rule instance, unique even when an
    // imported table carries duplicate patterns (a duplicate key would crash the LazyColumn)
    val rows = mutableListOf<RulesItem>()
    // A collapsed section keeps its header but skips its rows; the guard reads the
    // snapshot state during composition, so the header toggle recomposes the list.
    if (users.isNotEmpty()) {
        rows.add(RulesItem.Header("user", userTitle, users.size))
        if ("user" !in collapsed.value) users.forEach { rows.add(RulesItem.Row(it, all.indexOf(it))) }
    }
    if (builtins.isNotEmpty()) {
        rows.add(RulesItem.Header("builtin", builtinTitle, builtins.size))
        if ("builtin" !in collapsed.value) builtins.forEach { rows.add(RulesItem.Row(it, all.indexOf(it))) }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHost) },
        floatingActionButton = {
            FloatingActionButton(onClick = { addOpen = true }) { Text("+") }
        }
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding)) {
            // search row + overflow (import / reset live here, never above the list)
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = ui.rulesQuery,
                    onValueChange = { vm.onRulesQueryChanged(it) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.rules_search_hint)) },
                    trailingIcon = {
                        if (ui.rulesQuery.isNotEmpty()) {
                            IconButton(onClick = { vm.onRulesQueryChanged("") }) { Text("\u2715") }
                        }
                    }
                )
                Box {
                    IconButton(onClick = { moreOpen = true }) { Text("\u22EE") }
                    DropdownMenu(expanded = moreOpen, onDismissRequest = { moreOpen = false }) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.btn_rules_import)) },
                            onClick = { moreOpen = false; importOpen = true }
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.rules_reset_user)) },
                            onClick = { moreOpen = false; resetOpen = true }
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.btn_rules_reset)) },
                            onClick = { moreOpen = false; resetOpen = true }
                        )
                    }
                }
            }
            // route filter chips (short route tokens; full localized labels live in the picker)
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = ui.routeFilter < 0,
                    onClick = { vm.onRouteFilterChanged(-1) },
                    label = { Text(stringResource(R.string.rules_filter_all)) }
                )
                Rules.ALL_ROUTES.forEachIndexed { i, route ->
                    FilterChip(
                        selected = ui.routeFilter == i,
                        onClick = { vm.onRouteFilterChanged(i) },
                        label = { Text(Rules.routeName(route)) }
                    )
                }
            }
            Text(
                stringResource(R.string.rules_counter, filtered.size, all.size),
                fontSize = 12.sp,
                modifier = Modifier.padding(vertical = 2.dp)
            )
            if (rows.isEmpty()) {
                Box(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    contentAlignment = Alignment.Center
                ) {
                    Text(stringResource(R.string.rules_empty), fontSize = 13.sp)
                }
            } else {
                LazyColumn(modifier = Modifier.weight(1f)) {
                    items(rows, key = { item ->
                        when (item) {
                            is RulesItem.Header -> "hdr:" + item.id
                            is RulesItem.Row -> "row:" + item.uid
                        }
                    }) { item ->
                        when (item) {
                            is RulesItem.Header -> {
                                val isCollapsed = item.id in collapsed.value
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            collapsed.value = if (isCollapsed)
                                                collapsed.value - item.id
                                            else
                                                collapsed.value + item.id
                                        }
                                        .padding(vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        (if (isCollapsed) "\u25b8 " else "\u25be ") +
                                                item.title + "  (" + item.count + ")",
                                        fontSize = 13.sp
                                    )
                                }
                            }
                            is RulesItem.Row -> {
                                val rule = item.rule
                                val removedMsg = stringResource(R.string.rule_removed_snack, rule.pattern)
                                // hand-rolled row (the vendored material3 ListItem is the old
                                // headlineContent API): domain as headline, note as support text
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(rule.pattern, fontSize = 13.sp)
                                        if (rule.note.isNotEmpty()) {
                                            Text(rule.note, fontSize = 11.sp)
                                        }
                                    }
                                    // route as a tappable chip: opens the picker dialog; the route
                                    // semantics (direct/tor/tpws/relays) are unchanged
                                    FilterChip(
                                        selected = false,
                                        onClick = { routePick = rule },
                                        label = {
                                            Text(Rules.routeName(rule.route), fontSize = 11.sp)
                                        }
                                    )
                                    IconButton(onClick = {
                                        vm.removeRule(rule)
                                        scope.launch {
                                            val res = snackbarHost.showSnackbar(
                                                message = removedMsg,
                                                actionLabel = undoLabel,
                                                withDismissAction = true
                                            )
                                            if (res == SnackbarResult.ActionPerformed) vm.undoRemove()
                                        }
                                    }) { Text("\u2715") }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- add dialog: format hint + duplicate validation (the VM rejects a duplicate) ----
    if (addOpen) {
        var domain by remember { mutableStateOf("") }
        var routeIdx by remember { mutableStateOf(0) }
        var dupError by remember { mutableStateOf(false) }
        val emptyMsg = stringResource(R.string.log_domain_empty)
        AlertDialog(
            onDismissRequest = { addOpen = false },
            title = { Text(stringResource(R.string.rules_add_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = domain,
                        onValueChange = { domain = it; dupError = false },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        isError = dupError,
                        placeholder = { Text(stringResource(R.string.hint_domain_format)) },
                        supportingText = {
                            if (dupError) Text(stringResource(R.string.rule_duplicate))
                        }
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Rules.ALL_ROUTES.forEachIndexed { i, route ->
                            FilterChip(
                                selected = routeIdx == i,
                                onClick = { routeIdx = i },
                                label = { Text(Rules.routeName(route)) }
                            )
                        }
                    }
                    Text(stringResource(R.string.rules_add_hint), fontSize = 11.sp)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    var d = domain.trim()
                    if (d.isEmpty()) {
                        scope.launch { snackbarHost.showSnackbar(emptyMsg) }
                        return@TextButton
                    }
                    if (!d.startsWith(".") && !d.contains("/")) d = ".$d"   // CIDR keeps its form
                    if (vm.addDomainRule(d, routeIdx)) {
                        addOpen = false
                    } else {
                        // duplicate: the VM logged it; show the inline error and keep the dialog
                        dupError = true
                    }
                }) { Text(stringResource(R.string.btn_rule_add)) }
            },
            dismissButton = {
                TextButton(onClick = { addOpen = false }) { Text(stringResource(R.string.btn_cancel)) }
            }
        )
    }

    // ---- import dialog: paste text or pick a file via SAF (the raw field is gone) ----
    if (importOpen) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { importOpen = false },
            title = { Text(stringResource(R.string.rules_import_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = text,
                        onValueChange = { text = it },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 6,
                        placeholder = { Text(stringResource(R.string.rules_import_hint)) }
                    )
                    Text(stringResource(R.string.rules_import_format), fontSize = 11.sp)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (text.isNotBlank()) vm.importSwitchy(text)
                    importOpen = false
                }) { Text(stringResource(R.string.btn_import)) }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { importOpen = false; onImportFile() }) {
                        Text(stringResource(R.string.btn_rules_import_file))
                    }
                    TextButton(onClick = { importOpen = false }) {
                        Text(stringResource(R.string.btn_cancel))
                    }
                }
            }
        )
    }

    // ---- reset: confirmation dialog, full reset or only the user rules ----
    if (resetOpen) {
        AlertDialog(
            onDismissRequest = { resetOpen = false },
            title = { Text(stringResource(R.string.rules_reset_title)) },
            text = { Text(stringResource(R.string.rules_reset_message)) },
            confirmButton = {
                TextButton(onClick = { vm.resetRules(); resetOpen = false }) {
                    Text(stringResource(R.string.btn_rules_reset_all))
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { vm.resetUserRules(); resetOpen = false }) {
                        Text(stringResource(R.string.rules_reset_user))
                    }
                    TextButton(onClick = { resetOpen = false }) {
                        Text(stringResource(R.string.btn_cancel))
                    }
                }
            }
        )
    }

    // ---- route picker: tap on a row's route chip ----
    routePick?.let { rule ->
        AlertDialog(
            onDismissRequest = { routePick = null },
            title = { Text(stringResource(R.string.rules_route_title, rule.pattern)) },
            text = {
                Column {
                    routeLabels.forEachIndexed { i, label ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = routeIndexOf(rule.route) == i,
                                onClick = { vm.setRuleRoute(rule, i); routePick = null }
                            )
                            Text(label, fontSize = 13.sp, modifier = Modifier.padding(start = 8.dp))
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { routePick = null }) { Text(stringResource(R.string.btn_cancel)) }
            }
        )
    }
}
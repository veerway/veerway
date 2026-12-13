package io.github.veerway.domain.usecase

import io.github.veerway.core.Rules
import io.github.veerway.domain.repository.RulesSaver

/**
 * qva-mv4r: the rules-table use case - every mutation the Rules tab performs, each one
 * followed by the same persistence the Activity used to do inline (`saveRules()` right
 * after the mutation). The table itself ([core.Rules]) stays the shared-kernel type the
 * tunnel and the AutoPilot already consume; [adopt] replaces it on a switchy-action import,
 * mirroring the old `rules = r` rebind. Pure: no android.* / java.net.*.
 */
class RulesUseCase(rules: Rules, private val saver: RulesSaver) {

    var current: Rules = rules
        private set

    fun size(): Int = current.size()

    fun all(): List<Rules.Rule> = current.all()

    fun add(route: Rules.Route, domain: String, note: String?) {
        current.add(route, domain, note)
        persist()
    }

    fun remove(rule: Rules.Rule) {
        current.removeRule(rule)
        persist()
    }

    /** qva-rulesux: duplicate guard for the add dialog - the UI normalizes the input,
     *  the use case answers whether an equal pattern is already in the table. */
    fun find(pattern: String): Rules.Rule? = current.find(pattern)

    /** qva-rulesux: undo support - re-insert a rule at its original position (the table
     *  order is routing priority), then persist once. */
    fun insert(index: Int, rule: Rules.Rule) {
        current.insertAt(index, rule)
        persist()
    }

    /** qva-rulesux: "reset only my rules" - drops every rule [isUser] classifies as user
     *  in ONE pass / ONE persist; the builtin knowledge stays outside the use case. */
    fun removeUserRules(isUser: (Rules.Rule) -> Boolean): Int {
        val doomed = current.all().filter(isUser)
        if (doomed.isEmpty()) return 0
        val keep = current.all().filterNot(isUser)
        current.clear()
        current.addAll(keep)
        persist()
        return doomed.size
    }

    fun setRoute(rule: Rules.Rule, route: Rules.Route) {
        rule.route = route
        persist()
    }

    fun resetToBuiltin() {
        current.clear()
        current.addAll(Rules.builtin().all())
        persist()
    }

    /** null when the action text yields no rules - the caller logs and keeps the old table. */
    fun parseSwitchy(text: String): Rules? {
        val r = Rules.parseSwitchyAction(text)
        return if (r.size() == 0) null else r
    }

    fun adopt(parsed: Rules) {
        current = parsed
        persist()
    }

    /** qva-rg7v: merge semantics for the LAN settings file - MERGE, never replace:
     *  a remote rule whose pattern already exists re-routes IN PLACE (the table order
     *  is routing priority, last-match-wins, so moving rows would silently reshuffle
     *  precedence), unknown patterns are appended; the curated builtin rows the remote
     *  file does not mention survive untouched. Returns the number of changed rules
     *  (re-routed + appended); one persist only when something actually changed. */
    fun mergeRemote(remote: Rules): Int {
        var changed = 0
        for (r in remote.all()) {
            val existing = current.find(r.pattern)
            if (existing == null) {
                current.add(r.route, r.pattern, r.note)
                changed++
            } else if (existing.route != r.route) {
                existing.route = r.route
                changed++
            }
        }
        if (changed > 0) persist()
        return changed
    }

    private fun persist() {
        saver.save(current.toJson())
    }
}
package io.github.veerway

/** qva-7ndu: the shared zero-dependency check() harness for the Kotlin test runners.
 *  Same contract as the per-file check()/fails pair it replaces in UnitTest/UiTest:
 *  print one PASS/FAIL line per check, count failures, and let each runner decide
 *  its own exit code from [fails]. No JUnit, no Gradle, no network - deterministic
 *  and runnable from the plain `java -cp` invocations in oracle.sh/build.sh. */
object TCheck {
    var fails = 0

    fun check(name: String, ok: Boolean, detail: String) {
        println((if (ok) "PASS " else "FAIL ") + name + " :: " + detail)
        if (!ok) fails++
    }
}
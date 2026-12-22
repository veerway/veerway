package io.github.veerway

import io.github.veerway.core.Config
import io.github.veerway.transport.Bridges
import io.github.veerway.transport.HealthCheck
import io.github.veerway.transport.TorControlClient

/**
 * Live check of the "button" logic: HealthCheck over all paths,
 * TorControlClient (status/NEWNYM).
 * Runs in docker (see build.sh, step 3):
 * java -cp build/test-classes:build/test-kotlin-classes:build/classes:... io.github.veerway.TorTest 127.0.0.1
 *
 * Migrated from TorTest.java verbatim. The unused `c2` Config the Java copy
 * built next to the cookie branch is dropped (dead code; `tc` carries the cookie).
 */
object TorTest {
    @JvmStatic
    fun main(args: Array<String>) {
        val host = if (args.isNotEmpty()) args[0] else "127.0.0.1"
        val cfg = Config(host, 9050, 9889, 8443, 8445, 5353, 9051, "", "", host)

        println("=== HealthCheck (кнопка 'Диагностика') ===")
        println(HealthCheck.run(cfg))

        println("=== TorControlClient без cookie ===")
        println(TorControlClient(host, cfg.controlPort, "").status(cfg))

        val cookie = System.getenv("TOR_COOKIE")
        if (cookie != null && cookie.isNotEmpty()) {
            val tc = TorControlClient(host, cfg.controlPort, cookie)
            println("=== TorControlClient с cookie ===")
            println("version: " + tc.info("version"))
            println("NEWNYM:  " + (if (tc.newnym()) "ok" else "FAIL"))
            val circuits = tc.info("circuits")
            println("circuits: " + circuits.substring(0, minOf(200, circuits.length)))
        }

        println("=== Bridges ===")
        // The seed asset was dropped on purpose (seed bridges age quickly) and no
        // replacement ships - its absence is the expected state. State it
        // explicitly so an empty summary can't be misread as a parse result.
        val seed = java.nio.file.Path.of("assets/bridges.txt")
        if (!java.nio.file.Files.exists(seed)) {
            println("мосты: нет seed-ассета assets/bridges.txt (удалён намеренно) - ожидаемое состояние")
        } else {
            println(Bridges.summary(Bridges.parse(read(seed.toString()))))
        }

    }

    private fun read(path: String): String {
        return try {
            String(java.nio.file.Files.readAllBytes(java.nio.file.Path.of(path)))
        } catch (e: Exception) {
            ""
        }
    }
}
package io.github.veerway

import java.nio.file.Files
import java.nio.file.Paths

/** The shipped-source text pins that Test.main() used to read inline, as lazy vals.
 *  Same files, same content - only the read moment moved from "wherever the section ran" to
 *  "first use", which cannot matter: the sources never change while the oracle runs. */
object TestSources {
    private fun read(path: String): String = String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    // MainActivity (View+Compose) and the extracted MainController.
    val miUi: String by lazy { read("src/io/github/veerway/ui/MainActivity.kt") }
    val mcSrc: String by lazy { read("src/io/github/veerway/ui/MainController.kt") }
    // Uniqueness/negation pins scan the pair together.
    val uiAll: String by lazy { miUi + "\n" + mcSrc }
    // The core-layer readers (Rules.kt = rules+store, Config.kt = SOCKS creds).
    val rulesKt: String by lazy { read("src/io/github/veerway/core/Rules.kt") }
    // The rules-table use case: the atomic-replace pins sit next to the Rules.kt pin.
    val rulesUseCaseKt: String by lazy { read("src/io/github/veerway/domain/usecase/RulesUseCase.kt") }
    val cfgKt: String by lazy { read("src/io/github/veerway/core/Config.kt") }
    // The rules tab lives in ui/RulesScreen.kt.
    val rsUi: String by lazy { read("src/io/github/veerway/ui/RulesScreen.kt") }
    val kfSocksSrc: String by lazy { read("src/io/github/veerway/transport/Socks5.kt") }
    val kfFhSrc: String by lazy { read("src/io/github/veerway/tunnel/FlowHandler.kt") }
    val fhSrc: String by lazy { read("src/io/github/veerway/tunnel/FlowHandler.kt") }
    val stubAsset: String by lazy { read("assets/stubs.json") }
    val wtSrc: String by lazy { read("src/io/github/veerway/transport/WebtunnelProxy.kt") }
    val hcSrc: String by lazy { read("src/io/github/veerway/transport/HealthCheck.kt") }
    val libSrc: String by lazy { read("src/io/github/veerway/transport/TorLibProcess.kt") }
    val apSrc: String by lazy { read("src/io/github/veerway/service/AutoPilot.kt") }
    val tmSrc: String by lazy { read("src/io/github/veerway/transport/TorManager.kt") }
    val tsSrc: String by lazy { read("src/io/github/veerway/service/TunnelService.kt") }
    val tpSrc: String by lazy { read("src/io/github/veerway/transport/TorProbe.kt") }
    // The bridge-store seam: the seed asset is optional by design (no bridges.txt
    // ships), so the honest-degradation pins read the store source too.
    val bsSrc: String by lazy { read("src/io/github/veerway/transport/BridgeStore.kt") }
    val pcResRu: String by lazy { read("res/values/strings.xml") }
}
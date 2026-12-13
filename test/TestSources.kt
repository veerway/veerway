package io.github.veerway

import java.nio.file.Files
import java.nio.file.Paths

/** tic-1923: the shipped-source text pins that Test.main() used to read inline, as lazy vals.
 *  Same files, same content - only the read moment moved from "wherever the section ran" to
 *  "first use", which cannot matter: the sources never change while the oracle runs. */
object TestSources {
    private fun read(path: String): String = String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    // qva-k2md/qva-vrcp: MainActivity (View+Compose) and the extracted MainController.
    val miUi: String by lazy { read("src/io/github/veerway/ui/MainActivity.kt") }
    val mcSrc: String by lazy { read("src/io/github/veerway/ui/MainController.kt") }
    // qva-vrcp: uniqueness/negation pins scan the pair together.
    val uiAll: String by lazy { miUi + "\n" + mcSrc }
    // qva-fpib: the core-layer readers (Rules.kt = rules+store, Config.kt = SOCKS creds).
    val rulesKt: String by lazy { read("src/io/github/veerway/core/Rules.kt") }
    val cfgKt: String by lazy { read("src/io/github/veerway/core/Config.kt") }
    // qva-rulesux: the rules tab lives in ui/RulesScreen.kt.
    val rsUi: String by lazy { read("src/io/github/veerway/ui/RulesScreen.kt") }
    val kfSocksSrc: String by lazy { read("src/io/github/veerway/transport/Socks5.kt") }
    val kfFhSrc: String by lazy { read("src/io/github/veerway/tunnel/FlowHandler.kt") }
    val fhSrc: String by lazy { read("src/io/github/veerway/tunnel/FlowHandler.kt") }
    val stubAsset: String by lazy { read("assets/stubs.json") }
    val wtSrc: String by lazy { read("src/io/github/veerway/transport/WebtunnelProxy.kt") }
    val libSrc: String by lazy { read("src/io/github/veerway/transport/TorLibProcess.kt") }
    val apSrc: String by lazy { read("src/io/github/veerway/service/AutoPilot.kt") }
    val tmSrc: String by lazy { read("src/io/github/veerway/transport/TorManager.kt") }
    val tsSrc: String by lazy { read("src/io/github/veerway/service/TunnelService.kt") }
    val tpSrc: String by lazy { read("src/io/github/veerway/transport/TorProbe.kt") }
    val pcResRu: String by lazy { read("res/values/strings.xml") }
}
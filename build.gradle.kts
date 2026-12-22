// Gradle publication path for Veerway.
//
// The repository keeps its Gradle-less layout (build.sh: kotlinc/javac/d8/aapt2 on the
// host) as the fallback; this script maps the SAME files onto the standard Android
// source set so both paths compile identical inputs:
//   src/    -> java + kotlin sources (mixed Java/Kotlin, as kotlinc.sh does)
//   res/    -> resources
//   assets/ -> rules.json, stubs.json + the staged tor binaries/libs (
//              bridges.txt no longer ships - the seed sources are the settings.json
//              "bridges" merge and the in-app fetch)
//   libs/   -> jniLibs (arm64-v8a/libtor.so, staged by scripts/bootstrap.sh)
//   manifest.xml -> generated AndroidManifest.xml (see below)
//
// manifest.xml stays the SINGLE SOURCE OF TRUTH (shared with build.sh): namespace,
// SDK levels and versionCode/versionName are parsed from it here, never duplicated.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// ---------- manifest.xml -> AndroidManifest.xml mapping ----------
val manifestText = layout.projectDirectory.file("manifest.xml").asFile.readText()

fun manifestAttr(name: String): String =
    Regex("""$name="([^"]+)""").find(manifestText)?.groupValues?.get(1)
        ?: error("manifest.xml: attribute '$name' not found")

// AGP owns namespace (build.gradle), versionCode/versionName (defaultConfig) and the
// uses-sdk element (minSdk/targetSdk below), so those parts are stripped from the
// merger input. Everything else (permissions, activity, service, intent filters) is
// consumed verbatim from manifest.xml.
val generatedManifest = layout.buildDirectory.file("gradle/AndroidManifest.xml").get().asFile
generatedManifest.parentFile.mkdirs()
generatedManifest.writeText(
    manifestText
        .replace(Regex("""\s+package="[^"]*""""), "")
        .replace(Regex("""\s+version(Code|Name)="[^"]*""""), "")
        .replace(Regex("""\s*<uses-sdk[^>]*/>"""), "")
)

// ---------- signing (secrets never in git) ----------
// Publication keystore via environment:
//   VEERWAY_KEYSTORE       path to the .jks (gitignored; .gitignore covers *.jks)
//   VEERWAY_STORE_PASSWORD keystore password - REQUIRED with VEERWAY_KEYSTORE
//   VEERWAY_KEY_ALIAS      key alias (defaults to "veerway")
//   VEERWAY_KEY_PASSWORD   key password - REQUIRED with VEERWAY_KEYSTORE
// With VEERWAY_KEYSTORE set the passwords must be explicit: the well-known dev
// password must never be tried against a publication keystore - a renamed or
// missing secret has to fail fast at configuration time, not obscurely at
// signing time. The 'veerway' default belongs to the dev-keystore branch only.
// Without VEERWAY_KEYSTORE a throwaway DEV keystore is generated under build/
// (gitignored) with the same well-known dev password build.sh uses - it is not a
// secret, it only exists to keep `assembleRelease` runnable on a fresh clone.
val veerwayKeystore = System.getenv("VEERWAY_KEYSTORE")

fun requireSigningSecret(name: String): String =
    System.getenv(name)?.takeIf { it.isNotEmpty() }
        ?: error("$name must be set when VEERWAY_KEYSTORE is set - the 'veerway' dev password is only for the throwaway dev keystore")

val signingStore = if (veerwayKeystore != null) {
    file(veerwayKeystore)
} else {
    // Loud dev-fallback banner (kept for local convenience - fresh clones must
    // stay buildable without secrets - but never silent: a dev-signed APK must
    // never be mistaken for a publication-signed one).
    val banner = "=".repeat(78)
    println(
        "\n$banner\n" +
        "WARNING: VEERWAY_KEYSTORE is NOT set - signing with the throwaway DEV keystore.\n" +
        "WARNING: this APK is a DEV build and must NOT be published as a release.\n" +
        "WARNING: publication builds set VEERWAY_KEYSTORE + VEERWAY_STORE_PASSWORD /\n" +
        "WARNING: VEERWAY_KEY_PASSWORD (both required). CI enforces this via its\n" +
        "WARNING: empty-secret guard.\n" +
        "$banner\n"
    )
    layout.buildDirectory.file("dev-keystore.jks").get().asFile
}

// Credentials per branch: the publication keystore demands explicit secrets,
// the dev keystore keeps the well-known dev password (the ensureSigningKeystore
// task below generates it with it; build.sh's dev branch signs identically).
// var, not val: the Kotlin DSL script compiler rejects assignment to a
// top-level val in if/else branches ("'val' cannot be reassigned", Gradle
// 9.9.4) - the declarations below are assigned exactly once per branch.
var signingStorePassword: String
var signingKeyAlias: String
var signingKeyPassword: String
if (veerwayKeystore != null) {
    signingStorePassword = requireSigningSecret("VEERWAY_STORE_PASSWORD")
    signingKeyAlias = System.getenv("VEERWAY_KEY_ALIAS")?.takeIf { it.isNotEmpty() } ?: "veerway"
    signingKeyPassword = requireSigningSecret("VEERWAY_KEY_PASSWORD")
} else {
    signingStorePassword = System.getenv("VEERWAY_STORE_PASSWORD") ?: "veerway"
    signingKeyAlias = System.getenv("VEERWAY_KEY_ALIAS") ?: "veerway"
    signingKeyPassword = System.getenv("VEERWAY_KEY_PASSWORD") ?: "veerway"
}

val ensureSigningKeystore by tasks.registering(Exec::class) {
    description = "Generate the dev signing keystore when no VEERWAY_KEYSTORE is set"
    onlyIf { veerwayKeystore == null && !signingStore.exists() }
    doFirst {
        // keytool ships with the Gradle JVM; keep the dev credentials identical to
        // build.sh step 8 so both paths produce equivalently-signed dev APKs.
        commandLine(
            "keytool", "-genkey", "-keystore", signingStore.absolutePath,
            "-alias", "veerway", "-keyalg", "RSA", "-validity", "3650",
            "-storepass", "veerway", "-keypass", "veerway",
            "-dname", "CN=Veerway, OU=Veerway, O=Veerway",
        )
    }
}

// ---------- android ----------
android {
    namespace = manifestAttr("package")
    compileSdk = Regex("""targetSdkVersion="(\d+)""").find(manifestText)!!.groupValues[1].toInt()
    // The bootstrap platform is android-37.2 (Pkg.Revision 2); AGP 9 resolves the
    // minor platform explicitly. Bump together with scripts/bootstrap.sh PLAT_URL.
    compileSdkMinor = 2

    defaultConfig {
        applicationId = namespace
        minSdk = Regex("""minSdkVersion="(\d+)""").find(manifestText)!!.groupValues[1].toInt()
        targetSdk = Regex("""targetSdkVersion="(\d+)""").find(manifestText)!!.groupValues[1].toInt()
        versionCode = manifestAttr("versionCode").toInt()
        versionName = manifestAttr("versionName")
    }

    sourceSets {
        getByName("main") {
            manifest.srcFile(generatedManifest)
            java.setSrcDirs(listOf("src"))
            // AGP 9 built-in Kotlin does not inherit the java srcDirs - point it at
            // the same mixed Java/Kotlin tree explicitly (kotlinc.sh equivalent).
            kotlin.setSrcDirs(listOf("src"))
            res.setSrcDirs(listOf("res"))
            assets.setSrcDirs(listOf("assets"))
            jniLibs.setSrcDirs(listOf("libs"))
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        // Java 11 bytecode, same as the kotlinc -jvm-target 11 of the script path.
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    signingConfigs {
        create("release") {
            storeFile = signingStore
            storePassword = signingStorePassword
            keyAlias = signingKeyAlias
            keyPassword = signingKeyPassword
        }
    }

    buildTypes {
        release {
            // No minification/shrinking: the script path ships the full class set,
            // and parity between the two paths is the acceptance criterion.
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_11)
    }
}

tasks.named("preBuild") {
    dependsOn(ensureSigningKeystore)
}

dependencies {
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.kotlinx.coroutines.android)
}
// qva-fvxd: Gradle publication path for Veerway.
//
// The repository keeps its Gradle-less layout (build.sh: kotlinc/javac/d8/aapt2 on the
// host) as the fallback; this script maps the SAME files onto the standard Android
// source set so both paths compile identical inputs:
//   src/    -> java + kotlin sources (mixed Java/Kotlin, as kotlinc.sh does)
//   res/    -> resources
//   assets/ -> rules.json, stubs.json, bridges.txt + the staged tor binaries/libs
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
//   VEERWAY_STORE_PASSWORD / VEERWAY_KEY_ALIAS / VEERWAY_KEY_PASSWORD
// Without VEERWAY_KEYSTORE a throwaway DEV keystore is generated under build/
// (gitignored) with the same well-known dev password build.sh uses - it is not a
// secret, it only exists to keep `assembleRelease` runnable on a fresh clone.
val veerwayKeystore = System.getenv("VEERWAY_KEYSTORE")
val signingStore = if (veerwayKeystore != null) {
    file(veerwayKeystore)
} else {
    layout.buildDirectory.file("dev-keystore.jks").get().asFile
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
            storePassword = System.getenv("VEERWAY_STORE_PASSWORD") ?: "veerway"
            keyAlias = System.getenv("VEERWAY_KEY_ALIAS") ?: "veerway"
            keyPassword = System.getenv("VEERWAY_KEY_PASSWORD") ?: "veerway"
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
// qva-fvxd: Gradle build entry point. Single-module build rooted at the repository
// root: the android block in build.gradle.kts maps the Gradle-less layout (src/, res/,
// assets/, libs/, manifest.xml) onto the standard Android source set - no relocation.
// Central via its canonical repo1.maven.org host: mavenCentral() points at
// repo.maven.apache.org, whose DNS name does not resolve on every build host
// (qva-fvxd fresh-clone verification failed there). Same artifact tree.
pluginManagement {
    repositories {
        google()
        maven { url = uri("https://repo1.maven.org/maven2") }
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven { url = uri("https://repo1.maven.org/maven2") }
    }
}

rootProject.name = "veerway"
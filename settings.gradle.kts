pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }

    plugins {
        id("io.github.leanish.java-conventions") version "0.7.3"
    }
}

rootProject.name = "crypto"

include("crypto-core")

// secret-service has no release yet, so crypto-secret-service is only built, with its sources, when they are checked out
// next to this repository. CI does that, with the latest secret-service.
val secretService = file("../secret-service")
if (secretService.isDirectory) {
    include("crypto-secret-service")
    includeBuild(secretService)
}

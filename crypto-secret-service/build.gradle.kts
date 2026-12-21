description = "Encrypts with a keyset kept in secret-service, and follows its changes."

dependencies {
    api(project(":crypto-core"))
    api("io.github.leanish:secret-service-core:0.1.0-SNAPSHOT")

    testImplementation("io.github.leanish:secret-service-testkit:0.1.0-SNAPSHOT")
}

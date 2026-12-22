description = "Encrypts data for storage under keys that rotate on a schedule, and derives keyed identifiers."

dependencies {
    implementation(platform("tools.jackson:jackson-bom:3.3.1"))
    implementation("tools.jackson.core:jackson-databind")

    // An implementation of AES-GCM that shares no code with the JDK's.
    testImplementation("org.bouncycastle:bcprov-jdk18on:1.87")
    testImplementation("tools.jackson.core:jackson-databind")
}

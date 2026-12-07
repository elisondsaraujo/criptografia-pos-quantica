plugins {
    kotlin("jvm") version "2.4.21"
    application
}

group = "com.elisondsaraujo"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    // Bouncy Castle 1.87 — na 1.81 o provedor PQC (ML-KEM, ML-DSA) já vinha dentro
    // do bcprov-jdk18on; o artefato separado bcpqc-jdk18on não existe nessa versão.
    // A partir da 1.85 as classes PQC foram repackaged de org.bouncycastle.pqc.crypto.*
    // para org.bouncycastle.crypto.* (só ML-KEM/ML-DSA saíram do pacote antigo —
    // org.bouncycastle.pqc.crypto.* ainda existe na 1.87, com outros algoritmos).
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    mainClass.set("com.elisondsaraujo.pq.MainKt")
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    jvmToolchain(17)
}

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
    // Bouncy Castle 1.81 — na 1.81 o provedor PQC (ML-KEM, ML-DSA) já vem dentro
    // do bcprov-jdk18on; o artefato separado bcpqc-jdk18on não existe nessa versão.
    implementation("org.bouncycastle:bcprov-jdk18on:1.81")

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

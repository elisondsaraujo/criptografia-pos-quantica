package com.elisondsaraujo.pq

import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters

/**
 * Demonstração: Alice envia uma mensagem secreta a Bob com criptografia pós-quântica.
 *
 * 1. Bob gera o par híbrido (X25519 + ML-KEM-768) e publica as chaves públicas.
 * 2. Alice encapsula um segredo para Bob, deriva a chave AES e cifra a mensagem.
 * 3. Alice assina o pacote com ML-DSA-65 para Bob ter certeza de que veio dela
 *    e de que nada foi alterado no caminho.
 * 4. Bob desencapsula (chega à MESMA chave AES), decifra e verifica a assinatura.
 * 5. No fim, um teste de adulteração: um byte trocado no cifrado é rejeitado pelo GCM.
 */
fun main() {
    println("== Criptografia pós-quântica: Alice -> Bob ==\n")

    // --- Bob gera as chaves e publica as públicas ---
    val parBob = Hibrido.gerarPar()
    val publicaBob = Hibrido.publicaDe(parBob)
    val parAssinaturaAlice = Assinatura.gerarPar()
    val publicaAssinaturaAlice = parAssinaturaAlice.public as MLDSAPublicKeyParameters
    val privadaAssinaturaAlice = parAssinaturaAlice.private as MLDSAPrivateKeyParameters
    println("[Bob] par híbrido gerado: X25519 + ML-KEM-768")
    println("      chave pública ML-KEM-768: ${publicaBob.mlKem.encoded.size} bytes")
    println("[Alice] par ML-DSA-65 gerado (assinatura)")
    println("      chave pública ML-DSA-65: ${publicaAssinaturaAlice.encoded.size} bytes\n")

    // --- Alice encapsula, cifra e assina ---
    // O encapsulamento serializado é usado como AAD: o cifrado fica vinculado a ele,
    // então trocar o encapsulamento (ou o sal, ou a efêmera) invalida a decifragem.
    val texto = "Olá, Bob! Isso é segredo pós-quântico.".toByteArray(Charsets.UTF_8)
    val (encapsulamento, chaveAlice) = Hibrido.encapsular(publicaBob)
    val aad = encapsulamento.codificar()
    val cifrada = Hibrido.cifrar(chaveAlice, texto, aad)
    val pacote = encapsulamento.codificar() + cifrada.iv + cifrada.cifrado
    val assinatura = Assinatura.assinar(privadaAssinaturaAlice, pacote)
    println("[Alice] encapsulou o segredo para Bob (encapsulamento serializado: ${encapsulamento.codificar().size} bytes (sal 32 + X25519 32 + ML-KEM 1088))")
    println("[Alice] mensagem cifrada com AES-256-GCM (IV: ${cifrada.iv.size} bytes, cifrado: ${cifrada.cifrado.size} bytes)")
    println("[Alice] pacote assinado com ML-DSA-65 (assinatura: ${assinatura.size} bytes)\n")

    // --- Bob desencapsula, decifra e verifica ---
    val chaveBob = Hibrido.desencapsular(parBob, encapsulamento)
    println("[Bob] desencapsulou o segredo")
    println("     chave AES de Alice == chave AES de Bob? ${chaveAlice.encoded.contentEquals(chaveBob.encoded)}")
    val assinaturaOk = Assinatura.verificar(publicaAssinaturaAlice, pacote, assinatura)
    println("[Bob] assinatura válida? $assinaturaOk")
    val textoBob = Hibrido.decifrar(chaveBob, cifrada, aad).toString(Charsets.UTF_8)
    println("[Bob] mensagem decifrada: \"$textoBob\"\n")

    // --- Adulteração: trocar 1 byte do cifrado deve ser rejeitado ---
    val cifradoAdulterado = cifrada.cifrado.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
    print("[Atacante] trocou 1 byte do cifrado... ")
    try {
        Hibrido.decifrar(chaveBob, Hibrido.MensagemCifrada(cifrada.iv, cifradoAdulterado), aad)
        println("PROBLEMA: decifrou mesmo adulterado!")
    } catch (e: javax.crypto.AEADBadTagException) {
        println("rejeitado pelo AES-GCM (AEADBadTagException). Nenhum texto adulterado é entregue.")
    }

    println("\n== Demonstração concluída: segredo compartilhado, mensagem confidencial e autenticada. ==")
}

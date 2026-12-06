package com.elisondsaraujo.pq

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom

/**
 * Assinatura digital pós-quântica ML-DSA-65 (FIPS 204, o antigo Dilithium nível 3).
 *
 * Segurança equivalente a AES-192 contra ataques clássicos e quânticos. A assinatura tem
 * 3309 bytes e a chave pública, 1952 bytes — bem maiores que ECDSA, que é o preço da
 * resistência quântica. Quem assina prova que tem a chave privada; quem verifica só
 * precisa da chave pública e da mensagem original — qualquer byte adulterado invalida
 * a assinatura.
 */
object Assinatura {

    /** Gera um par de chaves ML-DSA-65 novo. */
    fun gerarPar(): AsymmetricCipherKeyPair {
        val gerador = MLDSAKeyPairGenerator()
        gerador.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        return gerador.generateKeyPair()
    }

    /**
     * Assina a mensagem com a chave privada. Devolve a assinatura (3309 bytes).
     *
     * Modo RANDOMIZADO (FIPS 204 admite os dois): a aleatoriedade é passada
     * explicitamente com [ParametersWithRandom], então cada assinatura da mesma
     * mensagem é diferente. O modo determinístico (sem aleatoriedade) também é
     * válido, mas não é o usado aqui.
     */
    fun assinar(privada: MLDSAPrivateKeyParameters, mensagem: ByteArray): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, ParametersWithRandom(privada, SecureRandom()))
        signer.update(mensagem, 0, mensagem.size)
        return signer.generateSignature()
    }

    /**
     * Verifica a assinatura com a chave pública. `false` = mensagem adulterada ou
     * assinatura errada. NUNCA lança exceção por assinatura malformada (truncada,
     * com tamanho errado, vazia): nesses casos devolve `false`.
     */
    fun verificar(publica: MLDSAPublicKeyParameters, mensagem: ByteArray, assinatura: ByteArray): Boolean {
        return try {
            val signer = MLDSASigner()
            signer.init(false, publica)
            signer.update(mensagem, 0, mensagem.size)
            signer.verifySignature(assinatura)
        } catch (e: Exception) {
            false
        }
    }
}

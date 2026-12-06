package com.elisondsaraujo.pq

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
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

    /** Assina a mensagem com a chave privada. Devolve a assinatura (3309 bytes). */
    fun assinar(privada: MLDSAPrivateKeyParameters, mensagem: ByteArray): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, privada)
        signer.update(mensagem, 0, mensagem.size)
        return signer.generateSignature()
    }

    /** Verifica a assinatura com a chave pública. `false` = mensagem adulterada ou assinatura errada. */
    fun verificar(publica: MLDSAPublicKeyParameters, mensagem: ByteArray, assinatura: ByteArray): Boolean {
        val signer = MLDSASigner()
        signer.init(false, publica)
        signer.update(mensagem, 0, mensagem.size)
        return signer.verifySignature(assinatura)
    }
}

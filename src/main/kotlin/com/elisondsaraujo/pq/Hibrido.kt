package com.elisondsaraujo.pq

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.NamedParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.spec.XECPublicKeySpec

/**
 * Troca de chaves HÍBRIDA: X25519 (clássica, JDK) + ML-KEM-768 (pós-quântica, FIPS 203).
 *
 * Inspirada no X25519MLKEM768 que o Chrome usa no TLS 1.3 (RFC 10024) — mas NÃO
 * idêntica a ele, e por isso NÃO interoperável com Chrome/OpenSSL. Diferenças:
 * (a) ordem da concatenação — aqui o segredo compartilhado é
 * `segredo ML-KEM || segredo X25519` (ML-KEM primeiro, como no RFC 10024);
 * (b) derivação — aqui é HKDF-SHA256 standalone com sal aleatório, enquanto o TLS
 * usa o key schedule do TLS 1.3 vinculado ao transcript do handshake;
 * (c) serialização — aqui é o formato próprio `sal || efêmera || ct` (1152 bytes),
 * enquanto o TLS usa os formatos de key_share do RFC 10024.
 * O híbrido protege nos dois mundos — se um dia o ML-KEM tiver uma falha, o X25519
 * continua segurando; se um computador quântico quebrar o X25519 (Shor), o ML-KEM segura.
 *
 * Tamanhos (ML-KEM-768): chave pública 1184 bytes, texto cifrado (encapsulamento) 1088 bytes,
 * segredo compartilhado 32 bytes, chave privada 2400 bytes. X25519: chave pública 32 bytes,
 * segredo 32 bytes.
 */
object Hibrido {

    /** Par de chaves híbrido de um participante (ex.: Bob). */
    data class ParHibrido(val x25519: KeyPair, val mlKem: AsymmetricCipherKeyPair)

    /** Chaves públicas híbridas de um participante — é o que se publica/troca. */
    data class PublicaHibrida(val x25519: PublicKey, val mlKem: MLKEMPublicKeyParameters)

    /**
     * Resultado do encapsulamento (o que Alice envia a Bob junto com a mensagem cifrada).
     * Tudo aqui é público: sal, chave efêmera e texto cifrado do ML-KEM podem viajar em claro.
     */
    data class Encapsulamento(val sal: ByteArray, val x25519Efemera: ByteArray, val mlKemCiphertext: ByteArray) {
        /** Serializa: sal (32) + X25519 efêmera (32) + ML-KEM (1088) = 1152 bytes. */
        fun codificar(): ByteArray = sal + x25519Efemera + mlKemCiphertext

        companion object {
            fun decodificar(bytes: ByteArray): Encapsulamento {
                require(bytes.size == TAM_ENCAPSULAMENTO_CODIFICADO) { "encapsulamento com tamanho inválido: ${bytes.size}" }
                return Encapsulamento(
                    sal = bytes.copyOfRange(0, 32),
                    x25519Efemera = bytes.copyOfRange(32, 64),
                    mlKemCiphertext = bytes.copyOfRange(64, 1152),
                )
            }
        }
    }

    /** Mensagem cifrada com AES-256-GCM: IV aleatório (12 bytes) + cifrado com tag de 128 bits. */
    data class MensagemCifrada(val iv: ByteArray, val cifrado: ByteArray)

    const val TAM_ENCAPSULAMENTO_CODIFICADO = 1152
    private const val INFO_HKDF = "pq-hibrido-x25519-mlkem768-v1"

    /** Gera um par de chaves híbrido novo (X25519 + ML-KEM-768). */
    fun gerarPar(): ParHibrido {
        val x25519 = KeyPairGenerator.getInstance("X25519").generateKeyPair()
        val geradorKem = MLKEMKeyPairGenerator()
        geradorKem.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        return ParHibrido(x25519, geradorKem.generateKeyPair())
    }

    /** Extrai as chaves públicas de um par híbrido (para publicar/enviar ao outro lado). */
    fun publicaDe(par: ParHibrido): PublicaHibrida =
        PublicaHibrida(par.x25519.public, par.mlKem.public as MLKEMPublicKeyParameters)

    /**
     * Alice encapsula um segredo para o dono da chave pública: gera um par X25519 efêmero,
     * faz o acordo X25519, encapsula no ML-KEM e deriva a chave AES com HKDF-SHA256
     * sobre (segredo ML-KEM || segredo X25519), ML-KEM primeiro, como no RFC 10024.
     * Devolve o encapsulamento e a chave AES.
     */
    fun encapsular(publica: PublicaHibrida): Pair<Encapsulamento, SecretKey> {
        val random = SecureRandom()

        // 1) X25519 clássico com chave efêmera (forward secrecy).
        val efemero = KeyPairGenerator.getInstance("X25519").generateKeyPair()
        val acordo = KeyAgreement.getInstance("X25519")
        acordo.init(efemero.private)
        acordo.doPhase(publica.x25519, true)
        val segredoX25519 = acordo.generateSecret()

        // 2) ML-KEM-768 (FIPS 203): encapsula um segredo para a chave pública do destinatário.
        val encapsulado = MLKEMGenerator(random).generateEncapsulated(publica.mlKem)
        val segredoMlKem = encapsulado.secret

        // 3) Sal aleatório (público) + HKDF-SHA256 sobre os dois segredos concatenados,
        // ML-KEM primeiro (RFC 10024).
        val sal = ByteArray(32).also { random.nextBytes(it) }
        val chaveAes = derivarChave(segredoMlKem + segredoX25519, sal)
        val encapsulamento = Encapsulamento(sal, x25519EmBytes(efemero.public), encapsulado.encapsulation)
        return encapsulamento to chaveAes
    }

    /**
     * Bob desencapsula: refaz o acordo X25519 com a chave efêmera de Alice, extrai o
     * segredo ML-KEM com a chave privada e deriva a MESMA chave AES com o mesmo sal.
     */
    fun desencapsular(par: ParHibrido, encapsulamento: Encapsulamento): SecretKey {
        val acordo = KeyAgreement.getInstance("X25519")
        acordo.init(par.x25519.private)
        acordo.doPhase(x25519DeBytes(encapsulamento.x25519Efemera), true)
        val segredoX25519 = acordo.generateSecret()

        val extrator = MLKEMExtractor(par.mlKem.private as MLKEMPrivateKeyParameters)
        val segredoMlKem = extrator.extractSecret(encapsulamento.mlKemCiphertext)

        return derivarChave(segredoMlKem + segredoX25519, encapsulamento.sal)
    }

    /**
     * Cifra com AES-256-GCM (IV aleatório de 12 bytes, tag de autenticação de 128 bits).
     * O `aad` opcional vincula o cifrado a um contexto (ex.: o encapsulamento serializado):
     * o mesmo AAD precisa ser passado em [decifrar], senão a autenticação falha.
     * Sem AAD, o cifrado não é vinculado a remetente, destinatário ou encapsulamento.
     */
    fun cifrar(chaveAes: SecretKey, textoClaro: ByteArray, aad: ByteArray? = null): MensagemCifrada {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, chaveAes, GCMParameterSpec(128, iv))
        if (aad != null) cipher.updateAAD(aad)
        return MensagemCifrada(iv, cipher.doFinal(textoClaro))
    }

    /**
     * Decifra com AES-256-GCM. Se qualquer byte do IV ou do cifrado tiver sido adulterado
     * (ou a chave estiver errada, ou o AAD divergir), lança [javax.crypto.AEADBadTagException] —
     * a mensagem é rejeitada em vez de entregar texto adulterado.
     */
    fun decifrar(chaveAes: SecretKey, mensagem: MensagemCifrada, aad: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, chaveAes, GCMParameterSpec(128, mensagem.iv))
        if (aad != null) cipher.updateAAD(aad)
        return cipher.doFinal(mensagem.cifrado)
    }

    /** HKDF-SHA256: extrai e expande o segredo concatenado para uma chave AES de 256 bits. */
    internal fun derivarChave(segredoConcatenado: ByteArray, sal: ByteArray): SecretKey {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(segredoConcatenado, sal, INFO_HKDF.toByteArray(Charsets.UTF_8)))
        val chave = ByteArray(32)
        hkdf.generateBytes(chave, 0, chave.size)
        return SecretKeySpec(chave, "AES")
    }

    /**
     * X25519 pública -> 32 bytes no formato do RFC 7748 (little-endian): a coordenada `u`
     * é serializada com o byte menos significativo primeiro. Formato interoperável com
     * qualquer outra implementação X25519 (libsodium, Go, OpenSSL).
     */
    internal fun x25519EmBytes(publica: PublicKey): ByteArray {
        val spec = KeyFactory.getInstance("X25519").getKeySpec(publica, XECPublicKeySpec::class.java)
        return (spec as XECPublicKeySpec).u.para32Bytes().reversedArray()
    }

    /**
     * 32 bytes no formato do RFC 7748 (little-endian) -> X25519 pública.
     * Conforme o RFC 7748 §5, o bit mais significativo do último byte é mascarado
     * na decodificação.
     */
    internal fun x25519DeBytes(bytes: ByteArray): PublicKey {
        require(bytes.size == 32) { "chave X25519 deve ter 32 bytes" }
        val littleEndian = bytes.copyOf()
        littleEndian[31] = (littleEndian[31].toInt() and 0x7f).toByte()
        val spec = XECPublicKeySpec(NamedParameterSpec("X25519"), BigInteger(1, littleEndian.reversedArray()))
        return KeyFactory.getInstance("X25519").generatePublic(spec)
    }

    private fun BigInteger.para32Bytes(): ByteArray {
        val b = toByteArray()
        return when {
            b.size == 32 -> b
            b.size == 33 && b[0] == 0.toByte() -> b.copyOfRange(1, 33)
            b.size < 32 -> ByteArray(32 - b.size) + b
            else -> throw IllegalArgumentException("chave X25519 inválida")
        }
    }
}

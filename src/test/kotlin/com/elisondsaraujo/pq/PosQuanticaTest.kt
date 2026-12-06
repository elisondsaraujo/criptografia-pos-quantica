package com.elisondsaraujo.pq

import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import javax.crypto.AEADBadTagException

class PosQuanticaTest {

    @Test
    fun `ML-KEM encapsular e desencapsular produz o mesmo segredo`() {
        val gerador = MLKEMKeyPairGenerator()
        gerador.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val par = gerador.generateKeyPair()
        val publica = par.public as MLKEMPublicKeyParameters
        val privada = par.private as MLKEMPrivateKeyParameters

        val encapsulado = MLKEMGenerator(SecureRandom()).generateEncapsulated(publica)
        val segredoExtraido = MLKEMExtractor(privada).extractSecret(encapsulado.encapsulation)

        assertArrayEquals(encapsulado.secret, segredoExtraido)
        assertEquals(32, encapsulado.secret.size)
        assertEquals(1088, encapsulado.encapsulation.size)
    }

    @Test
    fun `troca hibrida cifra e decifra a mensagem`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val texto = "mensagem secreta pós-quântica".toByteArray(Charsets.UTF_8)

        val cifrada = Hibrido.cifrar(chaveAlice, texto)
        val chaveBob = Hibrido.desencapsular(parBob, encapsulamento)

        assertArrayEquals(chaveAlice.encoded, chaveBob.encoded)
        assertArrayEquals(texto, Hibrido.decifrar(chaveBob, cifrada))
    }

    @Test
    fun `encapsulamento serializado e desserializado continua funcionando`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val bytes = encapsulamento.codificar()
        assertEquals(Hibrido.TAM_ENCAPSULAMENTO_CODIFICADO, bytes.size)

        val copia = Hibrido.Encapsulamento.decodificar(bytes)
        val chaveBob = Hibrido.desencapsular(parBob, copia)
        assertArrayEquals(chaveAlice.encoded, chaveBob.encoded)
    }

    @Test
    fun `mensagem adulterada falha no GCM`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val cifrada = Hibrido.cifrar(chaveAlice, "não me altere".toByteArray(Charsets.UTF_8))
        val chaveBob = Hibrido.desencapsular(parBob, encapsulamento)

        val adulterado = cifrada.cifrado.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertThrows(AEADBadTagException::class.java) {
            Hibrido.decifrar(chaveBob, Hibrido.MensagemCifrada(cifrada.iv, adulterado))
        }
    }

    @Test
    fun `chave errada falha ao decifrar`() {
        val parBob = Hibrido.gerarPar()
        val parOutro = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val cifrada = Hibrido.cifrar(chaveAlice, "segredo".toByteArray(Charsets.UTF_8))

        // Outra pessoa (com outro par) desencapsula o mesmo pacote e chega a outra chave.
        val chaveErrada = Hibrido.desencapsular(parOutro, encapsulamento)
        assertFalse(chaveAlice.encoded.contentEquals(chaveErrada.encoded))
        assertThrows(AEADBadTagException::class.java) {
            Hibrido.decifrar(chaveErrada, cifrada)
        }
    }

    @Test
    fun `assinatura ML-DSA valida verifica`() {
        val par = Assinatura.gerarPar()
        val publica = par.public as MLDSAPublicKeyParameters
        val privada = par.private as MLDSAPrivateKeyParameters
        val mensagem = "eu assino embaixo".toByteArray(Charsets.UTF_8)

        val assinatura = Assinatura.assinar(privada, mensagem)
        assertEquals(3309, assinatura.size)
        assertTrue(Assinatura.verificar(publica, mensagem, assinatura))
    }

    @Test
    fun `mensagem adulterada NAO verifica a assinatura`() {
        val par = Assinatura.gerarPar()
        val publica = par.public as MLDSAPublicKeyParameters
        val privada = par.private as MLDSAPrivateKeyParameters
        val mensagem = "contrato original".toByteArray(Charsets.UTF_8)

        val assinatura = Assinatura.assinar(privada, mensagem)
        val adulterada = "contrato ALTERADO".toByteArray(Charsets.UTF_8)
        assertFalse(Assinatura.verificar(publica, adulterada, assinatura))
    }

    @Test
    fun `assinatura nao verifica com outra chave publica`() {
        val parAlice = Assinatura.gerarPar()
        val parBob = Assinatura.gerarPar()
        val mensagem = "oi".toByteArray(Charsets.UTF_8)

        val assinatura = Assinatura.assinar(parAlice.private as MLDSAPrivateKeyParameters, mensagem)
        assertFalse(Assinatura.verificar(parBob.public as MLDSAPublicKeyParameters, mensagem, assinatura))
    }

    // --- Testes acrescentados na correção da auditoria (B3 e B5) ---

    @Test
    fun `tamanhos das chaves conferem com FIPS 203 e 204`() {
        val geradorKem = MLKEMKeyPairGenerator()
        geradorKem.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val parKem = geradorKem.generateKeyPair()
        assertEquals(1184, (parKem.public as MLKEMPublicKeyParameters).encoded.size)
        assertEquals(2400, (parKem.private as MLKEMPrivateKeyParameters).encoded.size)

        val parDsa = Assinatura.gerarPar()
        assertEquals(1952, (parDsa.public as MLDSAPublicKeyParameters).encoded.size)
        assertEquals(4032, (parDsa.private as MLDSAPrivateKeyParameters).encoded.size)
    }

    @Test
    fun `sal adulterado gera outra chave e falha no GCM`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val texto = "segredo".toByteArray(Charsets.UTF_8)
        val cifrada = Hibrido.cifrar(chaveAlice, texto)

        val salAdulterado = encapsulamento.sal.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val copia = encapsulamento.copy(sal = salAdulterado)
        val chaveBob = Hibrido.desencapsular(parBob, copia)
        assertFalse(chaveAlice.encoded.contentEquals(chaveBob.encoded))
        assertThrows(AEADBadTagException::class.java) {
            Hibrido.decifrar(chaveBob, cifrada)
        }
    }

    @Test
    fun `efemera X25519 adulterada gera outra chave e falha no GCM`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val texto = "segredo".toByteArray(Charsets.UTF_8)
        val cifrada = Hibrido.cifrar(chaveAlice, texto)

        val efemeraAdulterada = encapsulamento.x25519Efemera.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val copia = encapsulamento.copy(x25519Efemera = efemeraAdulterada)
        val chaveBob = Hibrido.desencapsular(parBob, copia)
        assertFalse(chaveAlice.encoded.contentEquals(chaveBob.encoded))
        assertThrows(AEADBadTagException::class.java) {
            Hibrido.decifrar(chaveBob, cifrada)
        }
    }

    @Test
    fun `decodificar com tamanho errado lanca IllegalArgumentException`() {
        assertThrows(IllegalArgumentException::class.java) {
            Hibrido.Encapsulamento.decodificar(ByteArray(100))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Hibrido.Encapsulamento.decodificar(ByteArray(1151))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Hibrido.Encapsulamento.decodificar(ByteArray(1153))
        }
    }

    @Test
    fun `IV adulterado falha no GCM`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val cifrada = Hibrido.cifrar(chaveAlice, "não me altere".toByteArray(Charsets.UTF_8))
        val chaveBob = Hibrido.desencapsular(parBob, encapsulamento)

        val ivAdulterado = cifrada.iv.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertThrows(AEADBadTagException::class.java) {
            Hibrido.decifrar(chaveBob, Hibrido.MensagemCifrada(ivAdulterado, cifrada.cifrado))
        }
    }

    @Test
    fun `mensagem vazia cifra e decifra`() {
        val parBob = Hibrido.gerarPar()
        val (encapsulamento, chaveAlice) = Hibrido.encapsular(Hibrido.publicaDe(parBob))
        val cifrada = Hibrido.cifrar(chaveAlice, ByteArray(0))
        val chaveBob = Hibrido.desencapsular(parBob, encapsulamento)
        assertArrayEquals(ByteArray(0), Hibrido.decifrar(chaveBob, cifrada))
    }

    @Test
    fun `duas encapsulacoes geram chaves e sais diferentes`() {
        val parBob = Hibrido.gerarPar()
        val publica = Hibrido.publicaDe(parBob)
        val (enc1, chave1) = Hibrido.encapsular(publica)
        val (enc2, chave2) = Hibrido.encapsular(publica)
        assertFalse(enc1.sal.contentEquals(enc2.sal))
        assertFalse(chave1.encoded.contentEquals(chave2.encoded))
    }

    @Test
    fun `assinatura truncada ou com tamanho errado nao verifica e nao lanca excecao`() {
        val par = Assinatura.gerarPar()
        val publica = par.public as MLDSAPublicKeyParameters
        val privada = par.private as MLDSAPrivateKeyParameters
        val mensagem = "contrato original".toByteArray(Charsets.UTF_8)
        val assinatura = Assinatura.assinar(privada, mensagem)

        // 3308 bytes (1 a menos que os 3309 válidos), 100 bytes e vazia.
        assertFalse(Assinatura.verificar(publica, mensagem, assinatura.copyOf(3308)))
        assertFalse(Assinatura.verificar(publica, mensagem, assinatura.copyOf(100)))
        assertFalse(Assinatura.verificar(publica, mensagem, ByteArray(0)))
    }
}

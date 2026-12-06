package com.elisondsaraujo.pq

import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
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
}

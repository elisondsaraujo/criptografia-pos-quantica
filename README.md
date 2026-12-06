# Criptografia pós-quântica em Kotlin

Troca de chaves **híbrida X25519 + ML-KEM-768** com **AES-256-GCM** e assinaturas
**ML-DSA-65** — os algoritmos pós-quânticos padronizados pelo NIST — em Kotlin,
usando o [Bouncy Castle](https://www.bouncycastle.org/) 1.87.

## O que é criptografia pós-quântica?

A criptografia que usamos hoje para trocar chaves e assinar — RSA, ECDH, ECDSA —
depende de problemas matemáticos (fatorar números grandes, logaritmo discreto) que
um computador quântico grande o suficiente resolve rápido com o **algoritmo de Shor**.
Ou seja: tudo que hoje é "seguro" para troca de chaves pode quebrar no dia em que
esse computador existir — e um atacante pode gravar o tráfego cifrado de hoje para
decifrar depois ("colete agora, decifre depois").

A resposta do NIST foi padronizar novos algoritmos, resistentes a ataques clássicos
**e** quânticos (finalizados em 2024):

| Algoritmo | Padrão | Uso | Neste projeto |
| --- | --- | --- | --- |
| ML-KEM (Kyber) | FIPS 203 | Troca de chaves (KEM) | ML-KEM-768 |
| ML-DSA (Dilithium) | FIPS 204 | Assinatura digital | ML-DSA-65 |
| SLH-DSA (SPHINCS+) | FIPS 205 | Assinatura digital | — |

## Por que o híbrido?

Em vez de trocar o X25519 pelo ML-KEM de uma vez, o projeto faz os **dois juntos** —
uma construção **inspirada no `X25519MLKEM768`** que o Chrome já usa no TLS 1.3
(RFC 10024), mas **não idêntica a ele** — portanto não interoperável com Chrome/OpenSSL.
As diferenças: (a) a concatenação aqui é `segredo ML-KEM || segredo X25519`
(ML-KEM primeiro, como no RFC), mas a derivação e a serialização são próprias;
(b) a derivação aqui é HKDF-SHA256 standalone com sal aleatório, enquanto o TLS usa
o key schedule do TLS 1.3 vinculado ao transcript do handshake; (c) a serialização
aqui é o formato próprio `sal || efêmera || ct` (1152 bytes), enquanto o TLS usa os
formatos de key_share do RFC 10024:

1. Alice gera uma chave X25519 efêmera e faz o acordo clássico com a pública de Bob.
2. Alice encapsula um segredo no ML-KEM-768 para a pública de Bob.
3. Os dois segredos (32 + 32 bytes) são concatenados (ML-KEM primeiro) e passados por
   **HKDF-SHA256**, que deriva a chave **AES-256-GCM**.
4. A mensagem é cifrada com AES-256-GCM (IV aleatório de 12 bytes, tag de 128 bits,
   com o encapsulamento serializado como AAD) e o pacote inteiro é assinado com
   **ML-DSA-65** (modo randomizado).

O híbrido protege nos dois mundos: se um dia aparecer uma falha no ML-KEM, o X25519
continua segurando; se um computador quântico quebrar o X25519, o ML-KEM segura.

## E o AES-256, é seguro contra o quântico?

Sim. O ataque quântico contra cifragem simétrica é o algoritmo de Grover, que só
corta a força pela metade: AES-256 passa a valer ~128 bits — que continua seguro.
O problema quântico é só o **assimétrico** (troca de chaves e assinatura). Por isso
o projeto mantém o AES-256-GCM para cifrar e só troca a parte assimétrica.

## Como rodar

Pré-requisitos: JDK 17+ e Gradle instalado.

```bash
gradle run     # demonstração: Alice envia uma mensagem secreta a Bob
gradle test    # testes (round-trip, adulteração, assinatura)
```

## Estrutura

```
src/main/kotlin/com/elisondsaraujo/pq/
├── Hibrido.kt     # X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM
├── Assinatura.kt  # ML-DSA-65: gerar par, assinar, verificar
└── Main.kt        # demo CLI (Alice -> Bob, com teste de adulteração)
src/test/kotlin/com/elisondsaraujo/pq/
└── PosQuanticaTest.kt
```

## Tamanhos (para ter noção do custo da resistência quântica)

Fontes: FIPS 203, Tabela 3 (ML-KEM-768) e FIPS 204, Tabela 2 (ML-DSA-65).

- ML-KEM-768: chave pública 1184 bytes, chave privada 2400 bytes, encapsulamento
  (ciphertext) 1088 bytes, segredo compartilhado 32 bytes. O encapsulamento
  serializado deste projeto tem 1152 bytes (sal 32 + X25519 32 + ML-KEM 1088).
- ML-DSA-65: chave pública 1952 bytes, chave privada 4032 bytes, assinatura 3309 bytes.
- X25519: chave pública 32 bytes, segredo 32 bytes.

Bem maiores que RSA/ECDSA — esse é o preço da segurança pós-quântica.

## Aviso

Projeto educacional. Para uso em produção, use bibliotecas auditadas (como o próprio
Bouncy Castle), nunca implemente os algoritmos do zero, e acompanhe as recomendações
atuais do NIST sobre os parâmetros.
